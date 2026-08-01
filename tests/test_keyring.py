from __future__ import annotations

import json
import pickle
import re
import sys
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from dfm_cover_dump.keyring import load_keyring


class LoadKeyringTests(unittest.TestCase):
    GUID_LOWER = "a1" * 16
    GUID_UPPER = GUID_LOWER.upper()
    OTHER_GUID = "c3" * 16
    KEY_LOWER = "b2" * 32
    KEY_UPPER = KEY_LOWER.upper()
    OTHER_KEY = "d4" * 32

    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.root = Path(self.temporary_directory.name)

    def write_text(self, text: str, name: str = "keyring.json") -> Path:
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def write_json(self, document: object) -> Path:
        return self.write_text(json.dumps(document))

    def test_loads_canonical_schema_and_normalises_hex(self) -> None:
        path = self.write_json(
            {
                "schema_version": 1,
                "keys": [
                    {
                        "guid": self.GUID_LOWER,
                        "key": self.KEY_LOWER,
                        "label": "fixture",
                    },
                    {"guid": self.OTHER_GUID.upper(), "key": self.OTHER_KEY.upper()},
                ],
            }
        )

        keyring = load_keyring(path)

        self.assertIsInstance(keyring, Mapping)
        self.assertEqual(
            dict(keyring),
            {
                self.GUID_UPPER: self.KEY_UPPER,
                self.OTHER_GUID.upper(): self.OTHER_KEY.upper(),
            },
        )

    def test_loads_existing_legacy_shape_and_ignores_flat_metadata(self) -> None:
        path = self.write_json(
            [
                {
                    "guid_raw": self.GUID_LOWER,
                    "aes_key": self.KEY_LOWER,
                    "guid_text": "legacy-format-guid",
                    "label": None,
                    "offset": 17,
                    "confidence": 0.5,
                    "enabled": True,
                }
            ]
        )

        self.assertEqual(dict(load_keyring(path)), {self.GUID_UPPER: self.KEY_UPPER})

    def test_returned_mapping_is_immutable_redacted_and_not_serializable(self) -> None:
        path = self.write_json(
            {
                "schema_version": 1,
                "keys": [{"guid": self.GUID_LOWER, "key": self.KEY_LOWER}],
            }
        )
        keyring = load_keyring(path)

        with self.assertRaises(TypeError):
            keyring[self.GUID_UPPER] = self.OTHER_KEY  # type: ignore[index]
        self.assertNotIn(self.KEY_UPPER, repr(keyring))
        self.assertNotIn(self.KEY_LOWER, repr(keyring))
        with self.assertRaises(TypeError):
            json.dumps(keyring)
        with self.assertRaises(TypeError):
            pickle.dumps(keyring)

    def test_coalesces_identical_duplicate_guid_after_normalisation(self) -> None:
        path = self.write_json(
            {
                "schema_version": 1,
                "keys": [
                    {"guid": self.GUID_LOWER, "key": self.KEY_LOWER},
                    {"guid": self.GUID_UPPER, "key": self.KEY_UPPER},
                ],
            }
        )

        self.assertEqual(dict(load_keyring(path)), {self.GUID_UPPER: self.KEY_UPPER})

    def test_rejects_conflicting_duplicate_guid_without_leaking_keys(self) -> None:
        path = self.write_json(
            {
                "schema_version": 1,
                "keys": [
                    {"guid": self.GUID_LOWER, "key": self.KEY_LOWER},
                    {"guid": self.GUID_UPPER, "key": self.OTHER_KEY},
                ],
            }
        )

        with self.assertRaises(ValueError) as caught:
            load_keyring(path)
        message = str(caught.exception)
        self.assertIn("duplicate GUID", message)
        self.assertNotIn(self.KEY_LOWER, message)
        self.assertNotIn(self.KEY_UPPER, message)
        self.assertNotIn(self.OTHER_KEY, message)

    def test_rejects_duplicate_json_object_members_at_any_depth(self) -> None:
        documents = [
            '{"schema_version":1,"schema_version":1,"keys":[]}',
            (
                '{"schema_version":1,"keys":[{"guid":"x","guid":"y",'
                '"key":"z"}]}'
            ),
            '{"' + self.KEY_LOWER + '":1,"' + self.KEY_LOWER + '":2}',
        ]
        for index, document in enumerate(documents):
            with self.subTest(index=index):
                with self.assertRaises(ValueError) as caught:
                    load_keyring(self.write_text(document, f"duplicate-{index}.json"))
                self.assertIn("duplicate object member", str(caught.exception))
                self.assertNotIn(self.KEY_LOWER, str(caught.exception))

    def test_rejects_missing_empty_and_directory_paths(self) -> None:
        with self.assertRaises(ValueError):
            load_keyring("")
        with self.assertRaises(FileNotFoundError):
            load_keyring(self.root / "missing.json")
        with self.assertRaises(IsADirectoryError):
            load_keyring(self.root)

        for index, content in enumerate(("", " \r\n\t")):
            with self.subTest(index=index):
                with self.assertRaisesRegex(ValueError, "file is empty"):
                    load_keyring(self.write_text(content, f"empty-{index}.json"))

    def test_rejects_empty_collections_and_invalid_root_types(self) -> None:
        documents = (
            [],
            {"schema_version": 1, "keys": []},
            None,
            "not-an-object",
            1,
            True,
        )
        for index, document in enumerate(documents):
            with self.subTest(document=document):
                with self.assertRaises(ValueError):
                    load_keyring(self.write_json(document))

    def test_rejects_wrong_schema_versions_and_root_fields(self) -> None:
        documents = (
            {"schema_version": True, "keys": [{}]},
            {"schema_version": 2, "keys": [{}]},
            {"keys": [{}]},
            {"schema_version": 1, "keys": [{}], "unexpected": "metadata"},
            {"schema_version": 1, "keys": {}},
        )
        for document in documents:
            with self.subTest(document=document):
                with self.assertRaises(ValueError):
                    load_keyring(self.write_json(document))

    def test_rejects_invalid_canonical_entries(self) -> None:
        invalid_entries = (
            None,
            [],
            {},
            {"guid": self.GUID_LOWER},
            {"key": self.KEY_LOWER},
            {
                "guid": self.GUID_LOWER,
                "key": self.KEY_LOWER,
                "unexpected": "metadata",
            },
            {"guid": self.GUID_LOWER, "key": self.KEY_LOWER, "label": 7},
            {"guid": self.GUID_LOWER, "key": self.KEY_LOWER, "label": {}},
        )
        for index, entry in enumerate(invalid_entries):
            with self.subTest(index=index):
                with self.assertRaises(ValueError):
                    load_keyring(
                        self.write_json({"schema_version": 1, "keys": [entry]})
                    )

    def test_rejects_invalid_guid_and_key_types_or_lengths_without_echo(self) -> None:
        invalid_pairs = (
            (None, self.KEY_LOWER),
            (7, self.KEY_LOWER),
            (self.GUID_LOWER[:-1], self.KEY_LOWER),
            (self.GUID_LOWER + "Z", self.KEY_LOWER),
            (self.GUID_LOWER, None),
            (self.GUID_LOWER, 7),
            (self.GUID_LOWER, self.KEY_LOWER[:-1]),
            (self.GUID_LOWER, self.KEY_LOWER + "Z"),
        )
        for index, (guid, key) in enumerate(invalid_pairs):
            with self.subTest(index=index):
                with self.assertRaises(ValueError) as caught:
                    load_keyring(
                        self.write_json(
                            {"schema_version": 1, "keys": [{"guid": guid, "key": key}]}
                        )
                    )
                message = str(caught.exception)
                self.assertNotIn(self.KEY_LOWER, message)
                self.assertNotIn(self.KEY_UPPER, message)

    def test_rejects_legacy_missing_fields_and_nested_metadata(self) -> None:
        invalid_entries = (
            {},
            {"guid_raw": self.GUID_LOWER},
            {"aes_key": self.KEY_LOWER},
            {
                "guid_raw": self.GUID_LOWER,
                "aes_key": self.KEY_LOWER,
                "nested": {},
            },
            {
                "guid_raw": self.GUID_LOWER,
                "aes_key": self.KEY_LOWER,
                "nested": [],
            },
        )
        for index, entry in enumerate(invalid_entries):
            with self.subTest(index=index):
                with self.assertRaises(ValueError):
                    load_keyring(self.write_json([entry]))

    def test_rejects_non_finite_legacy_metadata(self) -> None:
        for index, constant in enumerate(("NaN", "Infinity", "-Infinity", "1e9999")):
            document = (
                '[{"guid_raw":"'
                + self.GUID_LOWER
                + '","aes_key":"'
                + self.KEY_LOWER
                + '","metadata":'
                + constant
                + "}]"
            )
            with self.subTest(constant=constant):
                with self.assertRaisesRegex(ValueError, "non-finite|unsupported"):
                    load_keyring(self.write_text(document, f"constant-{index}.json"))

    def test_rejects_malformed_json_and_non_utf8_without_source_excerpt(self) -> None:
        secret_fragment = self.KEY_LOWER
        malformed = self.write_text(
            '{"schema_version":1,"keys":["' + secret_fragment + '",]}'
        )
        with self.assertRaises(ValueError) as caught:
            load_keyring(malformed)
        self.assertNotIn(secret_fragment, str(caught.exception))

        invalid_utf8 = self.root / "invalid-utf8.json"
        invalid_utf8.write_bytes(b"{\xff}")
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            load_keyring(invalid_utf8)

    def test_committed_example_is_instructional_but_contains_no_usable_key(self) -> None:
        example_path = ROOT / "config" / "keyring.example.json"
        text = example_path.read_text(encoding="utf-8")
        document = json.loads(text)

        self.assertIn("keyring.local.json", document["keys"][0]["label"])
        self.assertIn("Git-ignored", document["keys"][0]["label"])
        self.assertIsNone(re.search(r"(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", text))
        with self.assertRaisesRegex(ValueError, "invalid GUID"):
            load_keyring(example_path)


if __name__ == "__main__":
    unittest.main()
