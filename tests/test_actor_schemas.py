"""Static verification of Apify schemas, PPE plan, packaging, and 70+ signature threshold."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.billing import MICRO_USD_PER_USD, PPE_PRICES_MICRO_USD
from src.signatures import TECH_SIGNATURES

ACTOR_DIR = PROJECT_ROOT / ".actor"


class TestActorSchemasAndPackaging(unittest.TestCase):
    def test_actor_json_valid(self) -> None:
        data = json.loads((ACTOR_DIR / "actor.json").read_text(encoding="utf-8"))
        self.assertEqual(data["actorSpecification"], 1)
        self.assertEqual(data["name"], "website-tech-stack-headers-mcp")
        self.assertTrue((ACTOR_DIR / data["input"]).exists())
        self.assertTrue((ACTOR_DIR / data["output"]).exists())
        self.assertTrue((ACTOR_DIR / data["dockerfile"]).exists())
        self.assertTrue((ACTOR_DIR / data["storages"]["dataset"]).exists())

    def test_input_schema_string_list_has_no_items(self) -> None:
        schema = json.loads((ACTOR_DIR / "input_schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["type"], "object")
        self.assertEqual(schema["schemaVersion"], 1)
        props = schema["properties"]
        self.assertIn("urls", props)
        for prop_name, prop_def in props.items():
            if prop_def.get("editor") == "stringList":
                self.assertNotIn("items", prop_def, f"{prop_name} must not declare 'items'")

    def test_dataset_schema_has_empty_fields_for_apify_cloud_build(self) -> None:
        schema = json.loads((ACTOR_DIR / "dataset_schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["actorSpecification"], 1)
        self.assertEqual(schema["fields"], {})
        self.assertIn("overview", schema["views"])

    def test_output_schema_valid(self) -> None:
        schema = json.loads((ACTOR_DIR / "output_schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["type"], "object")
        self.assertEqual(schema["actorOutputSchemaVersion"], 1)
        self.assertIn("TECH_STACK_AUDIT_BRIEF.md", schema["properties"]["brief"]["template"])

    def test_pay_per_event_plan_exact(self) -> None:
        plan = json.loads((ACTOR_DIR / "pay_per_event_plan.json").read_text(encoding="utf-8"))
        self.assertEqual(plan["pricingModel"], "PAY_PER_EVENT")
        events = {ev["eventName"]: ev for ev in plan["events"]}
        self.assertEqual(
            set(events.keys()),
            {"actor-start", "site-fingerprinted", "tech-signal-emitted"},
        )
        self.assertEqual(events["actor-start"]["priceUsd"], 0.005)
        self.assertEqual(events["site-fingerprinted"]["priceUsd"], 0.004)
        self.assertEqual(events["tech-signal-emitted"]["priceUsd"], 0.002)
        for name, micro in PPE_PRICES_MICRO_USD.items():
            self.assertEqual(events[name]["priceMicroUsd"], micro)
            self.assertAlmostEqual(events[name]["priceUsd"], micro / MICRO_USD_PER_USD, places=6)

    def test_pyproject_glama_dockerfile_requirements(self) -> None:
        pyproject = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("[project.scripts]", pyproject)
        self.assertIn('website-tech-stack-headers-mcp = "src.main:main"', pyproject)
        glama = json.loads((PROJECT_ROOT / "glama.json").read_text(encoding="utf-8"))
        self.assertEqual(glama["maintainers"], ["allengoldon"])
        dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM apify/actor-python:3.12", dockerfile)
        reqs = (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("apify>=2.0.0,<4.0.0", reqs)

    def test_signature_catalog_exceeds_70_unique_technologies(self) -> None:
        ids = [sig.id for sig in TECH_SIGNATURES]
        self.assertGreaterEqual(len(ids), 70)
        self.assertEqual(len(ids), len(set(ids)))

    def test_no_cjk_characters_in_package(self) -> None:
        for path in PROJECT_ROOT.rglob("*"):
            if path.is_dir() or "__pycache__" in path.parts or ".git" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            for ch in text:
                self.assertFalse(
                    0x4E00 <= ord(ch) <= 0x9FFF,
                    f"Unexpected CJK char {ch!r} in {path}",
                )


if __name__ == "__main__":
    unittest.main()
