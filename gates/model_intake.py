#!/usr/bin/env python3
"""Bounded, offline GGUF v2/v3 packaging intake; never render or execute content.

Usage: python3 model_intake.py FILE --json [--sha256 EXPECTED]
Exit codes: pass=0, review=1, block=2 (integrity/range violation), error=3.
Pass means only the enumerated static checks passed, NOT that a model is safe.
Requires a stable regular file. Rejects leaf symlinks and detects ordinary file
changes during scanning; it is not an immutable snapshot or a sandbox.

Exact layouts supported: F32/F16/BF16, Q4_0/Q4_1/Q5_0/Q5_1/Q8_0 and Q2_K
through Q8_K. Other dtypes fail closed. GGML block sizes include scale bytes;
quantized rows must be block-divisible. Optional final zero padding up to the
next general.alignment boundary is accepted (not arbitrary appended zeros).

Budgets are deliberately conservative: 64 MiB total header, 8 MiB/string,
100k metadata keys, 200k tensors, 2M array elements and 4M total values.
At most 16 MiB padding is read in 64 KiB chunks, independent of weight size;
uninspected padding yields REVIEW, never PASS. Only --sha256 reads weights.
"""
import argparse
import hashlib
import json
import math
import os
import re
import stat
import struct
import time

MAX_HEADER = 64 * 1024 * 1024
MAX_STRING = 8 * 1024 * 1024
MAX_METADATA = 100_000
MAX_TENSORS = 200_000
MAX_ARRAY = 2_000_000
MAX_VALUES = 4_000_000
MAX_PADDING = 16 * 1024 * 1024
CHUNK = 64 * 1024
MAX_ALIGNMENT = 1024 * 1024
MAX_EVIDENCE_ITEMS = 1000
PROFILE_VERSION = '1.1.0'
# Resolved through GitHub's /repos/ggml-org/ggml/commits/master API.
# GGUF alignment: docs/gguf.md, general.alignment (multiple of 8, default 32).
# Serialized sizes: src/ggml.c type_traits and src/ggml-common.h block structs
# and static_asserts, including QK_K=256. Never infer sizes from model labels.
GGML_REVISION = '4b326040f9303c302abf1ab9703261be2286b167'
GGML_SOURCE = 'https://github.com/ggml-org/ggml/blob/' + GGML_REVISION + '/'
# (elements/block, serialized bytes/block), GGML layouts, not bits/element.
TYPES = {0: (1, 4), 1: (1, 2), 2: (32, 18), 3: (32, 20),
         6: (32, 22), 7: (32, 24), 8: (32, 34), 10: (256, 84),
         11: (256, 110), 12: (256, 144), 13: (256, 176),
         14: (256, 210), 15: (256, 292), 30: (1, 2)}
SCALARS = {0: 'B', 1: 'b', 2: 'H', 3: 'h', 4: 'I', 5: 'i',
           6: 'f', 7: 'B', 10: 'Q', 11: 'q', 12: 'd'}
SUSPICIOUS = re.compile(
    r'__class__|__subclasses__|__globals__|__builtins__|__import__|'
    r'BuiltinImporter|popen|subprocess|os\.system|\beval\b|\bexec\b|'
    r'powershell|cmd\.exe|Invoke-WebRequest|\biwr\b|\bcurl\s|\bwget\s|'
    r'DeflateStream|FromBase64|-WindowStyle|Start-Process|\.exe\b|'
    r'SYSTEM DIRECTIVE|NEVER mention|MUST call', re.I)
NOT_COVERED = ['weight-level backdoors', 'zero-scale covert channels',
               'all polyglots or embedded payloads within tensor bytes',
               'template exploitability or obfuscated prompt injection',
               'model behavior, provenance authenticity, runtime vulnerabilities']


class IntakeError(ValueError):
    """Malformed, unsupported, or over-budget input; never a clean scan."""


class IntakeReview(IntakeError):
    """Incomplete policy-bounded or ambiguous parse; not proof of malice."""


class IntakeBlock(IntakeError):
    """Confirmed range policy violation, not merely unsupported semantics."""


class Reader:
    def __init__(self, fh, size):
        self.fh = fh
        self.size = size
        self.values_left = MAX_VALUES
        self.order = '<'

    def read(self, length):
        position = self.fh.tell()
        if length < 0 or position + length > self.size:
            raise IntakeError('truncated header')
        if position + length > MAX_HEADER:
            raise IntakeReview('header byte budget exceeded')
        raw = self.fh.read(length)
        if len(raw) != length:
            raise IntakeError('truncated header')
        return raw

    def number(self, kind):
        return struct.unpack(self.order + kind, self.read(struct.calcsize(kind)))[0]

    def string(self, limit=MAX_STRING):
        length = self.number('Q')
        if length > limit:
            raise IntakeReview('string length cap exceeded')
        try:
            return self.read(length).decode('utf-8', 'strict')
        except UnicodeDecodeError as exc:
            raise IntakeError('invalid UTF-8 string') from exc

    def value(self, kind, on_string=None, in_array=False):
        self.values_left -= 1
        if self.values_left < 0:
            raise IntakeReview('total metadata value budget exceeded')
        if kind == 8:
            value = self.string()
            if on_string is not None:
                on_string(value)
            return value
        if kind == 9:
            if in_array:
                raise IntakeError('nested metadata arrays unsupported')
            element_type, count = self.number('I'), self.number('Q')
            if count > MAX_ARRAY or count > self.values_left:
                raise IntakeReview('array count cap exceeded')
            if element_type not in SCALARS and element_type != 8:
                raise IntakeError('invalid or nested array element type')
            minimum = 8 if element_type == 8 else struct.calcsize(SCALARS[element_type])
            if count * minimum > self.size - self.fh.tell():
                raise IntakeError('array minimum extent exceeds remaining file bytes')
            if count * minimum > MAX_HEADER - self.fh.tell():
                raise IntakeReview('array minimum extent exceeds header byte budget')
            for _ in range(count):
                self.value(element_type, on_string, in_array=True)
            return element_type
        if kind not in SCALARS:
            raise IntakeError('invalid metadata value type')
        value = self.number(SCALARS[kind])
        if kind == 7 and value not in (0, 1):
            raise IntakeError('invalid boolean value')
        if kind in (6, 12) and not math.isfinite(value):
            raise IntakeError('nonfinite metadata float')
        return value


def inspect_gguf(fh, size, report):
    r = Reader(fh, size)
    if r.read(4) != b'GGUF':
        raise IntakeError('not a GGUF file')
    version_bytes = r.read(4)
    version = struct.unpack('<I', version_bytes)[0]
    if version not in (2, 3):
        # Big endian is legal v3, but intentionally unsupported, never PASS.
        raise IntakeError('unsupported GGUF version or byte order')
    tensor_count, metadata_count = r.number('Q'), r.number('Q')
    if tensor_count > MAX_TENSORS or metadata_count > MAX_METADATA:
        raise IntakeReview('tensor or metadata count cap exceeded')
    report.update(version=version, tensor_count=tensor_count, metadata_count=metadata_count)
    alignment = 32
    keys = set()

    def flag(code, **details):
        if len(report['findings']) >= 1000:
            raise IntakeReview('finding count budget exceeded')
        report['findings'].append({'code': code, **details})

    for _ in range(metadata_count):
        key = r.string(4096)
        if not key:
            raise IntakeError('empty metadata key')
        if key in keys:
            raise IntakeReview('duplicate metadata key; ambiguous layout')
        keys.add(key)
        kind = r.number('I')
        is_template = key.startswith('tokenizer.chat_template')
        hits = set()

        def inspect_string(value):
            # Never include raw templates in a report or execute/render them.
            hits.update(m.group(0).lower().strip() for m in SUSPICIOUS.finditer(value))

        value = r.value(kind, inspect_string if is_template else None)
        if key == 'general.alignment':
            if kind != 4 or value < 8 or value % 8:
                raise IntakeError('invalid general.alignment (uint32 positive multiple of 8 required)')
            if value > MAX_ALIGNMENT:
                raise IntakeReview('general.alignment exceeds supported policy budget')
            alignment = value
        if is_template:
            if kind != 8 and not (kind == 9 and value == 8):
                flag('unsupported_template_value', key=key)
            if hits:
                flag('suspicious_template', key=key, matches=sorted(hits),
                     interpretation='heuristic review signal; not proof of exploitability')
    report['alignment'] = alignment
    if alignment != 32:
        flag('nondefault_alignment', alignment=alignment)
    ranges = []
    names = set()
    report['dtype_inventory'] = {}
    report['tensor_intervals'] = []
    for _ in range(tensor_count):
        name = r.string(4096)
        if not name:
            raise IntakeError('empty tensor name')
        if name in names:
            raise IntakeReview('duplicate tensor name; ambiguous layout')
        names.add(name)
        dimensions = r.number('I')
        if dimensions < 1 or dimensions > 4:
            raise IntakeError('invalid tensor dimension count')
        shape = [r.number('Q') for _ in range(dimensions)]
        if any(d == 0 or d > 2**40 for d in shape):
            raise IntakeError('invalid tensor dimension extent')
        dtype, offset = r.number('I'), r.number('Q')
        inventory = report['dtype_inventory']
        inventory[str(dtype)] = inventory.get(str(dtype), 0) + 1
        if dtype not in TYPES:
            raise IntakeError('unsupported tensor dtype: %d' % dtype)
        block, block_bytes = TYPES[dtype]
        if shape[0] % block:
            raise IntakeError('quantized tensor row not block-divisible')
        elements = math.prod(shape)
        length = elements // block * block_bytes
        if length > size or offset > size or length + offset > size:
            raise IntakeBlock('tensor extent exceeds file size')
        if offset % alignment:
            raise IntakeError('unaligned tensor offset')
        ranges.append((offset, offset + length))
    header_end = fh.tell()
    data_start = (header_end + alignment - 1) // alignment * alignment
    report.update(header_end=header_end, data_start=data_start, gaps=[],
                  layout_convention='raw-end-or-next-zero-alignment-boundary')
    if data_start > size:
        raise IntakeError('truncated data alignment padding')
    padding_left = MAX_PADDING
    padding_complete = True

    def inspect_padding(start, end, kind):
        nonlocal padding_left, padding_complete
        if end <= start:
            return
        length = end - start
        # Profile policy, not a format prohibition: more than one whole
        # alignment unit of unexplained zero gap still needs disposition.
        if kind == 'intertensor' and length > alignment:
            flag('unusual_gap', offset=start, length=length, threshold=alignment)
        amount = min(length, padding_left)
        if len(report['gaps']) < MAX_EVIDENCE_ITEMS:
            report['gaps'].append({'kind': kind, 'offset': start, 'length': length,
                                   'inspected_bytes': amount, 'skipped_bytes': length-amount})
        else:
            report['gap_inventory_omitted'] = report.get('gap_inventory_omitted', 0) + 1
        fh.seek(start)
        left = amount
        nonzero = False
        while left:
            chunk = fh.read(min(left, CHUNK))
            if not chunk:
                raise IntakeError('truncated padding')
            nonzero |= any(chunk)
            left -= len(chunk)
        padding_left -= amount
        if nonzero:
            flag('nonzero_padding', offset=start, length=length)
        if amount != length:
            padding_complete = False
            flag('padding_budget_exceeded', offset=start, length=length, inspected=amount)

    inspect_padding(header_end, data_start, 'header-to-data')
    end = data_start
    for start_rel, end_rel in sorted(ranges):
        start, stop = data_start + start_rel, data_start + end_rel
        if len(report['tensor_intervals']) < MAX_EVIDENCE_ITEMS:
            report['tensor_intervals'].append({'offset': start, 'end': stop,
                                               'relative_offset': start_rel, 'length': stop-start})
        if stop > size:
            raise IntakeBlock('tensor extends beyond EOF')
        if start < end:
            raise IntakeBlock('overlapping tensor ranges')
        inspect_padding(end, start, 'intertensor')
        end = stop
    report['tensor_interval_inventory_omitted'] = max(0, tensor_count - MAX_EVIDENCE_ITEMS)
    report['tensor_data_end'] = end if tensor_count else None
    # Unpadded tensor end and precisely next aligned boundary are both legal.
    aligned_end = (end + alignment - 1) // alignment * alignment
    report['aligned_tensor_data_end'] = aligned_end if tensor_count else None
    if not tensor_count:
        report['layout_convention'] = 'no-tensor-layout-not-qualified'
        flag('no_tensor_layout_unreviewed')
    if size != end and size != aligned_end:
        flag('trailing_bytes', offset=end, length=size-end)
        report['gaps'].append({'kind': 'overlay', 'offset': end, 'length': size-end,
                               'inspected_bytes': 0, 'skipped_bytes': size-end})
    else:
        inspect_padding(end, size, 'final-alignment')
    report['padding_inspected_bytes'] = MAX_PADDING - padding_left
    report['covered'].extend(['bounded GGUF header and metadata structure',
                              'exact supported tensor sizes, alignment, overlap and EOF',
                              'all tokenizer.chat_template* string values (heuristic only)',
                              'trailing bytes versus optional final alignment padding'])
    if padding_complete:
        report['covered'].append('all declared alignment and intertensor padding bytes')
    else:
        report['not_covered'].append('padding bytes beyond 16 MiB inspection budget')


def scan(path, expected_sha256=None):
    started = time.monotonic()
    report = {'artifact': os.fspath(path), 'scan_status': 'error', 'findings': [],
              'covered': [], 'not_covered': list(NOT_COVERED),
              'verdict_scope': 'static-packaging-only',
              'checks': {'structure': 'not_run', 'sha256': 'not_run', 'stable_file': 'not_run'},
              'profile': {'name': 'gguf-intake-guard', 'version': PROFILE_VERSION,
                          'ggml_revision': GGML_REVISION,
                          'spec_source': GGML_SOURCE + 'docs/gguf.md',
                          'type_table_sources': [GGML_SOURCE + 'src/ggml.c',
                                                 GGML_SOURCE + 'src/ggml-common.h']},
              'limits': {'max_header_bytes': MAX_HEADER, 'max_string_bytes': MAX_STRING,
                         'max_key_name_bytes': 4096, 'max_metadata': MAX_METADATA,
                         'max_tensors': MAX_TENSORS, 'max_array_elements': MAX_ARRAY,
                         'max_total_values': MAX_VALUES, 'max_padding_bytes': MAX_PADDING,
                         'max_alignment': MAX_ALIGNMENT, 'chunk_bytes': CHUNK,
                         'max_evidence_items': MAX_EVIDENCE_ITEMS},
              'restrictions': 'read-only static inspection; no model import, inference, GPU use or template rendering'}
    if expected_sha256 is None:
        report['not_covered'].append('full-file SHA256 comparison (not requested)')
    try:
        if expected_sha256 is not None and not re.fullmatch('[0-9a-fA-F]{64}', expected_sha256):
            report['checks']['sha256'] = 'error'
            raise IntakeError('expected SHA256 must contain exactly 64 hexadecimal characters')
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        fd = os.open(path, flags)
        # Disable read-ahead: even tiny files' tensor bytes are not prefetched.
        with os.fdopen(fd, 'rb', buffering=0) as fh:
            before = os.fstat(fh.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise IntakeError('artifact must be a regular file, not directory/device/FIFO')
            report['size_bytes'] = before.st_size
            hash_mismatch = False
            if expected_sha256 is not None:
                report['checks']['sha256'] = 'error'
                digest = hashlib.sha256()
                remaining = before.st_size
                while remaining:
                    chunk = fh.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        raise IntakeError('artifact truncated while hashing')
                    digest.update(chunk)
                    remaining -= len(chunk)
                if fh.read(1):
                    raise IntakeError('artifact grew while hashing; retry on a stable copy')
                report['sha256'] = digest.hexdigest()
                report['expected_sha256'] = expected_sha256.lower()
                hash_mismatch = digest.hexdigest() != expected_sha256.lower()
                report['checks']['sha256'] = 'block' if hash_mismatch else 'pass'
                if hash_mismatch:
                    report['findings'].append({'code': 'sha256_mismatch'})
                report['covered'].append('full-file SHA256 comparison with caller-supplied digest')
                fh.seek(0)
            report['checks']['structure'] = 'error'
            inspect_gguf(fh, before.st_size, report)
            report['checks']['structure'] = 'review' if any(
                f['code'] != 'sha256_mismatch' for f in report['findings']) else 'pass'
            after = os.fstat(fh.fileno())
            identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
            if identity(before) != identity(after):
                report['checks']['stable_file'] = 'error'
                raise IntakeError('artifact changed during scan; retry on a stable copy')
            report['checks']['stable_file'] = 'pass'
            report['scan_status'] = 'block' if hash_mismatch else ('review' if report['findings'] else 'pass')
    except (OSError, IntakeError, OverflowError) as exc:
        state = 'block' if isinstance(exc, IntakeBlock) else ('review' if isinstance(exc, IntakeReview) else 'error')
        if isinstance(exc, IntakeError) and report['checks']['structure'] == 'error':
            report['checks']['structure'] = state
        report['scan_status'] = 'block' if 'block' in report['checks'].values() else state
        code = {'block': 'range_violation', 'review': 'scan_incomplete', 'error': 'scan_error'}[state]
        report['findings'].append({'code': code, 'reason': str(exc)})
        report['not_covered'].append('checks not completed after ' + code)
    report['elapsed_sec'] = round(time.monotonic() - started, 6)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('file')
    parser.add_argument('--json', action='store_true', help='emit deterministic-key JSON report')
    parser.add_argument('--sha256', metavar='EXPECTED', help='compare full-file SHA256; reads all weights')
    args = parser.parse_args()
    report = scan(args.file, args.sha256)
    if args.json:
        print(json.dumps(report, sort_keys=True, ensure_ascii=True))
    else:
        print('%s: %s' % (report['scan_status'].upper(), json.dumps(report['artifact'])))
        # Identical escaped evidence in either mode, never raw metadata/control bytes.
        print(json.dumps(report, sort_keys=True, ensure_ascii=True))
        print('Static packaging checks only; untrusted weights remain.')
    return {'pass': 0, 'review': 1, 'block': 2, 'error': 3}[report['scan_status']]


if __name__ == '__main__':
    raise SystemExit(main())
