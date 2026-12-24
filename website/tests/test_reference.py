"""Tests for reference.py, which reads the output of `wacs --docs`."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import reference  # noqa: E402

ARGUMENTS = """-
 name: Main
 arguments:
  -
   name: renew
   description: "Renew with <code>\u2011\u2011force</code> or \\"wait\\"."
  -
   name: vaultsecret
   description: "Secret to save."
   secret: true

-
 name: "Manual"
 pluginid: aaaaaaaa-0000-0000-0000-000000000001
 plugintype: source
 condition: "--source manual"
 arguments:
  -
   name: host
   description: "A host name."
   default: "none"

"""

PLUGINS = """-
 name: "Zone B"
 id: bbbbbbbb-0000-0000-0000-000000000002
 trigger: zoneb
 external: true
 provider: Example
 description: "Create records at B"
 type: validation.dns
 options:
  Token:
    type: "string"

-
 name: "Manual"
 id: aaaaaaaa-0000-0000-0000-000000000001
 trigger: manual
 description: "Manually enter host names"
 type: source
 options:
  Plugin:
    type: "string"

"""

SETTINGS = """Client:
  ClientName:
    type: "string"
    default: "'FastACME'"
    description:
      "The name of the client.

      A second paragraph that
      continues on the next line."

Validation:
  Dns:
    PropagationDelay:
      type: "number"
      default: "30"
      description: "Seconds to wait."
"""


class ParserTests(unittest.TestCase):
    def test_arguments_are_read_with_their_details(self):
        main, manual = reference.parse_arguments(ARGUMENTS)
        self.assertEqual(main.name, "Main")
        self.assertIsNone(main.plugin_id)
        renew, secret = main.arguments
        self.assertEqual(renew.description, 'Renew with <code>--force</code> or "wait".')
        self.assertFalse(renew.secret)
        self.assertTrue(secret.secret)
        self.assertEqual(manual.condition, "--source manual")
        self.assertEqual(manual.arguments[0].default, "none")

    def test_plugins_get_a_path_from_type_and_trigger(self):
        zone, manual = reference.parse_plugins(PLUGINS)
        self.assertTrue(zone.external)
        self.assertEqual(zone.provider, "Example")
        self.assertEqual(zone.path, "validation/dns/zoneb")
        self.assertEqual(manual.path, "source/manual")

    def test_settings_form_a_tree(self):
        client, validation = reference.parse_settings(SETTINGS)
        name = client.children[0]
        self.assertTrue(client.is_group)
        self.assertEqual(name.path, "Client.ClientName")
        self.assertEqual(
            name.attributes["description"],
            "The name of the client.\n\nA second paragraph that continues on the next line.",
        )
        delay = validation.children[0].children[0]
        self.assertEqual(delay.path, "Validation.Dns.PropagationDelay")
        self.assertEqual(delay.attributes["default"], "30")

    def test_an_unknown_key_stops_the_parser(self):
        with self.assertRaises(reference.ReferenceError):
            reference.parse_arguments(ARGUMENTS.replace(" condition:", " requires:"))
        with self.assertRaises(reference.ReferenceError):
            reference.parse_plugins(PLUGINS.replace(" provider:", " vendor:"))
        with self.assertRaises(reference.ReferenceError):
            reference.parse_settings(SETTINGS.replace('      default: "30"', '      fallback: "30"'))

    def test_a_broken_string_stops_the_parser(self):
        with self.assertRaises(reference.ReferenceError):
            reference.parse_arguments(ARGUMENTS.replace('"A host name."', '"A host name.'))
        with self.assertRaises(reference.ReferenceError):
            reference.parse_arguments(ARGUMENTS.replace('"A host name."', '"A \\n name."'))


class FolderTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, text in (("arguments.yml", ARGUMENTS), ("plugins.yml", PLUGINS), ("settings.yml", SETTINGS)):
            (self.folder / name).write_text(text, encoding="utf-8")

    def test_load_joins_options_and_plugins(self):
        loaded = reference.load(self.folder)
        self.assertEqual([group.name for group in loaded.main], ["Main"])
        self.assertEqual([plugin.trigger for plugin in loaded.plugins], ["manual", "zoneb"])
        self.assertEqual(loaded.plugins[0].arguments[0].name, "host")
        self.assertEqual(loaded.plugins[0].condition, "--source manual")

    def test_load_rejects_options_of_an_unknown_plugin(self):
        text = ARGUMENTS.replace("000000000001", "000000000009")
        (self.folder / "arguments.yml").write_text(text, encoding="utf-8")
        with self.assertRaises(reference.ReferenceError):
            reference.load(self.folder)

    def test_normalized_text_does_not_depend_on_the_order_of_plugins(self):
        first, second = PLUGINS.split("\n\n", 1)
        swapped = second.rstrip("\n") + "\n\n" + first + "\n\n"
        with_crlf = "\ufeff" + swapped.replace("\n", "\r\n")
        expected = reference._normalized("plugins.yml", PLUGINS)
        self.assertEqual(reference._normalized("plugins.yml", with_crlf), expected)
        self.assertEqual(reference._normalized("plugins.yml", expected), expected)
        self.assertLess(expected.index("Manual"), expected.index("Zone B"))

    def test_main_options_stay_in_front(self):
        manual, main = ARGUMENTS.split("\n\n", 1)[1], ARGUMENTS.split("\n\n", 1)[0]
        swapped = manual.rstrip("\n") + "\n\n" + main + "\n\n"
        normalized = reference._normalized("arguments.yml", swapped)
        self.assertLess(normalized.index("name: Main"), normalized.index('name: "Manual"'))

    def test_a_partial_folder_cannot_update_the_reference(self):
        (self.folder / reference.PARTIAL).write_text("partial\n", encoding="utf-8")
        with self.assertRaises(reference.ReferenceError):
            reference.update(self.folder)
        with self.assertRaises(reference.ReferenceError):
            reference.check(self.folder)


class RepositoryTests(unittest.TestCase):
    """The data in website/reference and the plugin projects of this repository."""

    def test_the_kept_reference_loads(self):
        loaded = reference.load()
        self.assertEqual([group.name for group in loaded.main], ["Main", "Account"])
        self.assertGreater(len(loaded.plugins), 40)
        self.assertTrue(loaded.settings)

    def test_the_kept_files_are_normalized(self):
        for name in reference.FILES:
            text = (reference.REFERENCE_DIR / name).read_text(encoding="utf-8")
            self.assertEqual(reference._normalized(name, text), text, name)

    def test_shared_and_sample_plugin_projects_are_left_out(self):
        names = [project.parent.name for project in reference.plugin_projects()]
        self.assertTrue(names)
        self.assertFalse([name for name in names if ".common." in name or name.endswith(".reference")])


if __name__ == "__main__":
    unittest.main()
