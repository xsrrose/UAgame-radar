from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools.build_rpc_schema import generate


class RpcSchemaTests(unittest.TestCase):
    def test_native_property_then_rpc_order_retains_inheritance(self):
        structs = {'Base': {'super': None}, 'Child': {'super': 'Base'}}
        declarations = {'Base': {'ZBase': 'int32'}, 'Child': {'ZChild': 'int32'}}
        with TemporaryDirectory() as directory:
            root = Path(directory)
            functions = root / 'Test_functions.cpp'
            functions.write_text('// Function Test.Base.ABase\n// (Net, NetServer)\n'
                                 '// Function Test.Child.AChild\n// (Net, NetServer)\n')
            usmap = root / 'test.usmap'
            usmap.write_bytes(b'test')
            with patch('tools.build_rpc_schema.sdk_classes', return_value=declarations), \
                    patch('tools.build_rpc_schema.read_usmap', return_value={'structs': structs}):
                table = generate(root, usmap, 'Child')
        self.assertEqual([f['name'] for f in table['fields']], ['ZBase', 'ABase', 'ZChild', 'AChild'])
        self.assertEqual(table['field_bound'], 5)
