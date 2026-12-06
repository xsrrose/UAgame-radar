import copy
import unittest

from uagame_asset_registry import build_registry, apply_registry


class AssetRegistryTests(unittest.TestCase):
    def setUp(self):
        self.exports = [{'packet_index': 1, 'entries': [{'guid': 101, 'outer': 500,
            'path_source': 'short_name_index', 'short_name_index': 250, 'path_mode': 1,
            'checksum': 99}]}]
        self.content = [{'packet_index': 1, 'actor_guid': 10, 'open': True, 'archetype_guid': 101}]
        self.seed = {'source_sha256': 'first', 'bindings': [{'actor_guid': 10, 'item_id': 1000,
                     'identity_source': 'persistent_instance_tcp_join'}]}
        self.target = {'source_sha256': 'second', 'bindings': [], 'unresolved_instances': []}
        self.registry = build_registry([(self.seed, self.exports, self.content),
                                        (self.target, self.exports, self.content)])
        self.catalog = {1000: {'name': 'Known item'}}

    def apply(self, exports=None, content=None, report=None, registry=None):
        return apply_registry(report or self.target, exports or self.exports, content or self.content,
                              registry or self.registry, self.catalog)['bindings']

    def test_guid_is_not_asset_identity(self):
        exports = copy.deepcopy(self.exports)
        exports[0]['entries'][0]['guid'] = 999
        content = [{**self.content[0], 'actor_guid': 20, 'archetype_guid': 999}]
        result = self.apply(exports, content)
        self.assertEqual(result[0]['actor_guid'], 20)
        self.assertEqual(result[0]['item_id'], 1000)

    def test_checksum_outer_and_unreviewed_capture_rejected(self):
        for key, value in [('outer', 501), ('checksum', 100), ('path_mode', 0), ('short_name_index', 251)]:
            exports = copy.deepcopy(self.exports)
            exports[0]['entries'][0][key] = value
            self.assertEqual(self.apply(exports=exports), [])
        self.assertEqual(self.apply(report={**self.target, 'source_sha256': 'other'}), [])

    def test_conflict_and_reopened_actors_rejected(self):
        contradictory = copy.deepcopy(self.seed)
        contradictory['bindings'][0]['item_id'] = 2000
        registry = build_registry([(self.seed, self.exports, self.content),
                                   (contradictory, self.exports, self.content),
                                   (self.target, self.exports, self.content)])
        self.assertEqual(len(registry['conflicts']), 1)
        self.assertEqual(self.apply(registry=registry), [])
        self.assertEqual(self.apply(content=self.content + [{**self.content[0], 'packet_index': 2}]), [])

    def test_propagated_mapping_cannot_become_a_seed(self):
        seed = copy.deepcopy(self.seed)
        seed['bindings'][0]['identity_source'] = 'audited_capture_asset_fingerprint'
        registry = build_registry([(seed, self.exports, self.content)])
        self.assertEqual(registry['entries'], [])

    def test_new_capture_new_actor_guids_reuses_validated_assets(self):
        exports, content, bindings = [], [], []
        for i in range(4):
            exports.append({'packet_index': 1, 'entries': [{**self.exports[0]['entries'][0],
                            'guid': 100+i, 'outer': 500+i, 'short_name_index': 250+i}]})
            content.append({'packet_index': 1, 'actor_guid': 10+i, 'open': True, 'archetype_guid': 100+i})
            bindings.append({'actor_guid': 10+i, 'item_id': 1000+i, 'identity_source': 'persistent_instance_tcp_join'})
        registry = build_registry([({**self.seed, 'bindings': bindings}, exports, content)])
        next_content = [{**r, 'actor_guid': r['actor_guid']+100} for r in content]
        next_bindings = [{**r, 'actor_guid': r['actor_guid']+100} for r in bindings[:3]]
        report = {**self.target, 'source_sha256': 'never-seen', 'bindings': next_bindings}
        catalog = {1000+i: {'name': str(i)} for i in range(4)}
        result = apply_registry(report, exports, next_content, registry, catalog)
        self.assertEqual(result['asset_registry_added'], 1)
        self.assertEqual(result['bindings'][-1]['actor_guid'], 113)
        self.assertEqual(result['bindings'][-1]['item_id'], 1003)
        report['bindings'][0]['item_id'] = 1002
        result = apply_registry(report, exports, next_content, registry, catalog)
        self.assertEqual(result['asset_registry_status'], 'asset_version_conflict')
        self.assertEqual(result['asset_registry_added'], 0)


if __name__ == '__main__':
    unittest.main()
