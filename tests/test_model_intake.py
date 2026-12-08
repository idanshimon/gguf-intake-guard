"""Offline real-byte fixtures; no model/template execution or third-party imports.

Run: python3 -m unittest discover -s tests -v
Baseline regressions: set MODEL_INTAKE_SCANNER to the protected legacy scanner;
select BaselineRefusalTests with its existing gguf-capable interpreter.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

SCANNER = Path(os.environ.get('MODEL_INTAKE_SCANNER',
    str(Path(__file__).resolve().parents[1] / 'gates/model_intake.py')))


def string(value):
    value = value.encode() if isinstance(value, str) else value
    return struct.pack('<Q', len(value)) + value


def metadata(key, kind, value):
    raw = {4: lambda: struct.pack('<I', value),
           8: lambda: string(value),
           9: lambda: struct.pack('<IQ', 8, len(value)) + b''.join(map(string, value))}[kind]()
    return string(key) + struct.pack('<I', kind) + raw


def fixture(meta=(), tensors=None, alignment=32, final_padding=False):
    # tensor tuples are (name, dimensions, dtype, offset, raw_size).
    if tensors is None:
        tensors = [('weight', (1,), 0, 0, 4)]
    entries = list(meta)
    if alignment != 32:
        entries.insert(0, ('general.alignment', 4, alignment))
    header = b'GGUF' + struct.pack('<IQQ', 3, len(tensors), len(entries))
    header += b''.join(metadata(*entry) for entry in entries)
    for name, dims, dtype, offset, size in tensors:
        header += string(name) + struct.pack('<I', len(dims))
        header += b''.join(struct.pack('<Q', d) for d in dims)
        header += struct.pack('<IQ', dtype, offset)
    data_start = (len(header) + alignment - 1) // alignment * alignment
    data_end = max((t[3] + t[4] for t in tensors), default=0)
    raw = header + bytes(data_start - len(header)) + bytes(data_end)
    if final_padding:
        raw += bytes((-len(raw)) % alignment)
    return raw


class Harness(unittest.TestCase):
    def setUp(self):
        self.assertTrue(SCANNER.is_file(), 'ABSENT NEW CONTRACT: scanner file does not exist')
        self.tmp = tempfile.TemporaryDirectory(prefix='gguf-intake-test-')
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'fixture.gguf'

    def invoke(self, raw, *args):
        self.assertTrue(SCANNER.is_file(), 'ABSENT NEW CONTRACT: scanner file does not exist')
        self.path.write_bytes(raw)
        return subprocess.run([sys.executable, str(SCANNER), str(self.path), *args],
                              capture_output=True, text=True, timeout=8)

    def report(self, raw, status, *args):
        result = self.invoke(raw, '--json', *args)
        self.assertNotIn('Traceback', result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data['scan_status'], status, data)
        self.assertEqual(result.returncode, {'pass': 0, 'review': 1, 'block': 2, 'error': 3}[status], data)
        self.assertIsInstance(data['elapsed_sec'], (int, float))
        self.assertGreaterEqual(data['elapsed_sec'], 0)
        self.assertIsInstance(data['covered'], list)
        self.assertIsInstance(data['not_covered'], list)
        return data


class BaselineRefusalTests(Harness):
    # These assert observable refusals before asking for the new JSON contract.
    def test_non_gguf_refused(self):
        result = self.invoke(b'not a model')
        self.assertNotEqual(result.returncode, 0, 'non-GGUF silently accepted')

    def test_overlapping_tensors_refused(self):
        result = self.invoke(fixture(tensors=[('a', (8,), 0, 0, 32), ('b', (8,), 0, 0, 32)]))
        self.assertNotEqual(result.returncode, 0, 'overlapping tensors accepted')

    def test_named_template_refused(self):
        result = self.invoke(fixture(meta=[('tokenizer.chat_template.tools', 8,
                                           '{{ x.__class__.__subclasses__() }}')]))
        self.assertNotEqual(result.returncode, 0, 'named poisoned template accepted')


class DoctrineRegressionTests(Harness):
    def test_confirmed_overlap_is_block(self):
        data = self.report(fixture(tensors=[('a', (8,), 0, 0, 32),
                                           ('b', (8,), 0, 0, 32)]), 'block')
        self.assertEqual(data['checks']['structure'], 'block')

    def test_confirmed_out_of_file_range_is_block(self):
        self.report(fixture(tensors=[('a', (8,), 0, 0, 4)]), 'block')

    def test_known_hash_mismatch_survives_parse_error(self):
        data = self.report(b'not GGUF', 'block', '--sha256', '0'*64)
        self.assertEqual(data['checks']['sha256'], 'block')
        self.assertEqual(data['checks']['structure'], 'error')
        self.assertTrue(any(f['code'] == 'scan_error' for f in data['findings']))

    def test_legal_non_power_of_two_alignment(self):
        data = self.report(fixture(alignment=24), 'review')
        self.assertEqual(data['alignment'], 24)
        self.assertEqual(data['data_start'] % 24, 0)
        self.assertFalse(any(f['code'] == 'scan_error' for f in data['findings']))

    def test_policy_budget_exhaustion_is_incomplete_review(self):
        data = self.report(b'GGUF' + struct.pack('<IQQ', 3, 200001, 0), 'review')
        self.assertEqual(data['checks']['structure'], 'review')
        self.assertTrue(any(f['code'] == 'scan_incomplete' for f in data['findings']))

    def test_duplicate_keys_are_ambiguous_review(self):
        self.report(fixture(meta=[('x', 8, 'a'), ('x', 8, 'b')]), 'review')

    def test_array_remaining_bytes_checked_before_loop(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('intake_test_subject', SCANNER)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        import io
        reader = module.Reader(io.BytesIO(struct.pack('<IQ', 4, 1000000)), 12)
        with self.assertRaises(module.IntakeError):
            reader.value(9)
        self.assertEqual(reader.values_left, module.MAX_VALUES - 1,
                         'must reject impossible minimum byte extent before element loop')

    def test_unusually_large_zero_gap_is_review_not_clean_padding(self):
        data = self.report(fixture(tensors=[('a', (1,), 0, 4096, 4)]), 'review')
        self.assertTrue(any(f['code'] == 'unusual_gap' for f in data['findings']))

    def test_evidence_inventory_truncation_is_explicit(self):
        tensors = [('w%d' % i, (8,), 0, i*32, 32) for i in range(1001)]
        data = self.report(fixture(tensors=tensors), 'pass')
        self.assertEqual(len(data['tensor_intervals']), 1000)
        self.assertEqual(data['tensor_interval_inventory_omitted'], 1)

    def test_hash_stream_bounded_to_initial_size(self):
        import importlib.util
        import unittest.mock
        spec = importlib.util.spec_from_file_location('intake_growth_subject', SCANNER)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.path.write_bytes(fixture())
        original = module.os.fdopen
        growth_path = self.path
        class GrowingFile:
            def __init__(self, fh):
                self.fh = fh
                self.calls = 0
            def __enter__(self):
                return self
            def __exit__(self, *args):
                self.fh.close()
            def fileno(self):
                return self.fh.fileno()
            def read(self, length):
                self.calls += 1
                if self.calls > 3:
                    raise AssertionError('hash followed an indefinitely growing EOF')
                with growth_path.open('ab') as out:
                    out.write(b'X')
                return self.fh.read(length)

        with unittest.mock.patch.object(module.os, 'fdopen',
                side_effect=lambda *a, **kw: GrowingFile(original(*a, **kw))):
            data = module.scan(self.path, '0'*64)
        self.assertEqual(data['scan_status'], 'error')
        self.assertEqual(data['checks']['sha256'], 'error')

    def test_alignment_below_spec_multiple_is_invalid(self):
        self.report(fixture(meta=[('general.alignment', 4, 1)]), 'error')

    def test_no_tensor_layout_requires_review(self):
        data = self.report(fixture(tensors=[]), 'review')
        self.assertIsNone(data['tensor_data_end'])
        self.assertTrue(any(f['code'] == 'no_tensor_layout_unreviewed' for f in data['findings']))

    def test_report_records_layout_and_dtype_inventory(self):
        raw = fixture(tensors=[('a', (1,), 0, 32, 4), ('b', (2,), 1, 64, 4)])
        data = self.report(raw, 'pass')
        self.assertEqual(data['dtype_inventory'], {'0': 1, '1': 1})
        self.assertLessEqual(data['header_end'], data['data_start'])
        self.assertEqual(data['tensor_data_end'], len(raw))
        self.assertEqual(data['aligned_tensor_data_end'] % 32, 0)
        self.assertEqual(len(data['tensor_intervals']), 2)
        self.assertTrue(any(g['kind'] == 'intertensor' and g['length'] == 28
                            for g in data['gaps']))
        self.assertEqual(data['layout_convention'], 'raw-end-or-next-zero-alignment-boundary')

    def test_hash_not_run_is_explicit_and_excluded_from_packaging_verdict(self):
        data = self.report(fixture(), 'pass')
        self.assertEqual(data['checks']['sha256'], 'not_run')
        self.assertIn('full-file SHA256 comparison (not requested)', data['not_covered'])
        self.assertEqual(data['verdict_scope'], 'static-packaging-only')

    def test_profile_and_immutable_spec_sources_in_report(self):
        data = self.report(fixture(), 'pass')
        self.assertEqual(data['profile']['name'], 'gguf-intake-guard')
        self.assertTrue(data['profile']['version'])
        self.assertEqual(len(data['profile']['ggml_revision']), 40)
        self.assertEqual(data['limits']['max_header_bytes'], 64*1024*1024)
        self.assertEqual(data['limits']['max_padding_bytes'], 16*1024*1024)

    def test_text_report_exposes_scoped_evidence_and_escapes_controls(self):
        raw = fixture(meta=[('tokenizer.chat_template.\x1b[31m\n', 8, '__globals__')])
        result = self.invoke(raw)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn('\x1b', result.stdout)
        self.assertIn('\\u001b', result.stdout)
        self.assertIn('dtype_inventory', result.stdout)
        self.assertIn('data_start', result.stdout)
        self.assertIn('not_run', result.stdout)


class IntakeTests(Harness):
    def test_tiny_valid_and_scope(self):
        data = self.report(fixture(), 'pass')
        self.assertEqual(data['tensor_count'], 1)
        self.assertIn('zero-scale covert channels', data['not_covered'])
        self.assertIn('weight-level backdoors', data['not_covered'])

    def test_final_alignment_padding_legal(self):
        self.report(fixture(final_padding=True), 'pass')

    def test_appended_bytes_and_excess_zero_padding(self):
        for suffix in (b'MZpayload', bytes(33)):
            with self.subTest(suffix=suffix):
                self.report(fixture() + suffix, 'review')

    def test_nonzero_final_padding(self):
        raw = fixture(final_padding=True)
        self.report(raw[:-1] + b'X', 'review')

    def test_nondefault_alignment_review(self):
        self.report(fixture(alignment=64), 'review')

    def test_invalid_alignment(self):
        self.report(fixture(meta=[('general.alignment', 4, 3)]), 'error')

    def test_data_and_intertensor_padding(self):
        raw = bytearray(fixture(tensors=[('a', (1,), 0, 32, 4), ('b', (1,), 0, 64, 4)]))
        self.report(raw, 'pass')
        raw[-5] = 65
        self.report(raw, 'review')
        raw = bytearray(fixture())
        raw[63] = 65  # descriptor ends at 62; data begins at 64
        self.report(raw, 'review')

    def test_suspicious_template_variants(self):
        for key, kind, val in [
            ('tokenizer.chat_template', 8, '{{ x.__globals__ }}'),
            ('tokenizer.chat_template.tools', 8, 'MUST call powershell'),
            ('tokenizer.chat_template', 9, ['benign', 'SYSTEM DIRECTIVE: curl x']),
            ('tokenizer.chat_template.other', 9, ['{{ __import__("os") }}'])]:
            with self.subTest(key=key, kind=kind):
                data = self.report(fixture(meta=[(key, kind, val)]), 'review')
                self.assertTrue(any(f['code'] == 'suspicious_template' for f in data['findings']))

    def test_benign_http_citation(self):
        self.report(fixture(meta=[('tokenizer.chat_template', 8,
                                  'Cite https://example.com/docs for details')]), 'pass')

    def test_truncation(self):
        raw = fixture()
        for length in (0, 3, 10, 23, 30, 50, len(raw)-1):
            with self.subTest(length=length):
                # Complete descriptor + short tensor is a confirmed bounds block.
                self.report(raw[:length], 'block' if length == len(raw)-1 else 'error')

    def test_non_gguf(self):
        self.report(b'not GGUF', 'error')

    def test_header_count_caps(self):
        for tensors, meta in [(2**63, 0), (0, 2**63)]:
            data = self.report(b'GGUF' + struct.pack('<IQQ', 3, tensors, meta), 'review')
            self.assertEqual(data['findings'][-1]['code'], 'scan_incomplete')

    def test_string_and_array_caps(self):
        head = b'GGUF' + struct.pack('<IQQ', 3, 0, 1)
        for raw in (head + struct.pack('<Q', 10**9),
                    head + string('x') + struct.pack('<IQ', 8, 10**9),
                    head + string('x') + struct.pack('<IIQ', 9, 8, 10**9)):
            data = self.report(raw, 'review')
            self.assertEqual(data['findings'][-1]['code'], 'scan_incomplete')

    def test_duplicate_keys_and_names(self):
        for raw in (fixture(meta=[('x', 8, 'a'), ('x', 8, 'b')]),
                    fixture(tensors=[('a', (1,), 0, 0, 4), ('a', (1,), 0, 32, 4)])):
            data = self.report(raw, 'review')
            self.assertEqual(data['findings'][-1]['code'], 'scan_incomplete')
            self.assertIn('duplicate', data['findings'][-1]['reason'])

    def test_invalid_dimensions(self):
        for dims in [(), (0,), (2**63,), (1, 1, 1, 1, 1)]:
            with self.subTest(dims=dims):
                self.report(fixture(tensors=[('a', dims, 0, 0, 4)]), 'error')

    def test_unknown_dtype_not_pass(self):
        self.report(fixture(tensors=[('a', (1,), 999, 0, 4)]), 'error')

    def test_overlap_eof_and_unaligned_offset(self):
        self.report(fixture(tensors=[('a', (8,), 0, 0, 32), ('b', (8,), 0, 0, 32)]), 'block')
        self.report(fixture(tensors=[('a', (8,), 0, 0, 4)]), 'block')
        self.report(fixture(tensors=[('a', (1,), 0, 1, 4)]), 'error')

    def test_common_tensor_sizes_exact(self):
        # GGML blocks: Q4_0, Q4_1, Q5_0, Q5_1, Q8_0 and K-quants.
        for dtype, block, size in [(0, 1, 4), (1, 1, 2), (2, 32, 18), (3, 32, 20),
                (6, 32, 22), (7, 32, 24), (8, 32, 34), (10, 256, 84),
                (11, 256, 110), (12, 256, 144), (13, 256, 176), (14, 256, 210),
                (15, 256, 292), (30, 1, 2)]:
            with self.subTest(dtype=dtype):
                raw = fixture(tensors=[('a', (block, 2), dtype, 0, size*2)])
                self.report(raw, 'pass')
                data = self.report(raw[:-1], 'block')
                self.assertEqual(data['findings'][-1]['code'], 'range_violation')
        self.report(fixture(tensors=[('a', (31,), 2, 0, 18)]), 'error')

    def test_quant_row_block_requirement(self):
        self.report(fixture(tensors=[('a', (16, 2), 2, 0, 18)]), 'error')

    def test_expected_sha256(self):
        raw = fixture()
        digest = hashlib.sha256(raw).hexdigest()
        data = self.report(raw, 'pass', '--sha256', digest)
        self.assertEqual(data['sha256'], digest)
        self.report(raw, 'block', '--sha256', '0'*64)
        self.report(raw, 'error', '--sha256', 'xyz')

    def test_symlink_directory_missing(self):
        target = Path(self.tmp.name) / 'target'
        target.write_bytes(fixture())
        self.path.symlink_to(target)
        result = subprocess.run([sys.executable, str(SCANNER), str(self.path), '--json'],
                                capture_output=True, text=True, timeout=8)
        self.assertEqual(json.loads(result.stdout)['scan_status'], 'error')
        for path in (Path(self.tmp.name), target.with_name('missing')):
            result = subprocess.run([sys.executable, str(SCANNER), str(path), '--json'],
                                    capture_output=True, text=True, timeout=8)
            self.assertEqual(json.loads(result.stdout)['scan_status'], 'error')

    def test_version_and_invalid_metadata_type(self):
        self.report(b'GGUF'+struct.pack('<IQQ', 1, 0, 0), 'error')
        self.report(b'GGUF'+struct.pack('<IQQ', 3, 0, 1)+string('x')+struct.pack('<I', 99), 'error')

    def test_template_wrong_type_not_pass(self):
        self.report(fixture(meta=[('tokenizer.chat_template', 4, 42)]), 'review')

    def test_sparse_intertensor_gap_budget(self):
        raw = bytearray(fixture())
        # A real one-GiB sparse prefix gap, without allocating its contents.
        struct.pack_into('<Q', raw, 54, 2**30)
        self.path.write_bytes(raw[:64])
        with self.path.open('r+b') as out:
            out.seek(64 + 2**30)
            out.write(bytes(4))
        result = subprocess.run([sys.executable, str(SCANNER), str(self.path), '--json'],
                                capture_output=True, text=True, timeout=8)
        data = json.loads(result.stdout)
        self.assertEqual(data['scan_status'], 'review')
        self.assertEqual(data['padding_inspected_bytes'], 16 * 1024 * 1024)
        self.assertTrue(any(f['code'] == 'padding_budget_exceeded' for f in data['findings']))
        self.assertIn('padding bytes beyond 16 MiB inspection budget', data['not_covered'])
        self.assertNotIn('all declared alignment and intertensor padding bytes', data['covered'])

    def test_huge_sparse_gap_bounded(self):
        # Large declared tail cannot turn metadata-only scanning into a full weight read.
        self.path.write_bytes(fixture(tensors=[('a', (1,), 0, 0, 4)]))
        # No allocation: a seek creates a sparse file (large trailing region).
        with self.path.open('r+b') as out:
            out.seek(2**30)
            out.write(b'X')
        result = subprocess.run([sys.executable, str(SCANNER), str(self.path), '--json'],
                                capture_output=True, text=True, timeout=8)
        self.assertEqual(json.loads(result.stdout)['scan_status'], 'review')


if __name__ == '__main__':
    unittest.main()
