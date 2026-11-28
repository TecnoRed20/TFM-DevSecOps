import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def load_yaml(path):
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


class PipelineContracts(unittest.TestCase):
    def test_github_copies_are_identical(self):
        self.assertEqual((ROOT / ".github/workflows/pipeline.yml").read_bytes(),
                         (ROOT / "pipelines/github-actions/workflows/pipeline.yml").read_bytes())

    def test_actions_are_immutable_and_permissions_are_local(self):
        workflow = load_yaml(ROOT / ".github/workflows/pipeline.yml")
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        for job in workflow["jobs"].values():
            for step in job.get("steps", []):
                if "uses" in step:
                    if step["uses"].startswith("./"):
                        self.assertTrue((ROOT / step["uses"] / "action.yml").is_file())
                    else:
                        self.assertRegex(step["uses"], r"@[a-f0-9]{40}$")
        self.assertEqual(workflow["jobs"]["publish"]["needs"], "audit")
        self.assertIn("ENABLE_PUBLISH", workflow["jobs"]["publish"]["if"])

    def test_github_export_images_only_for_publication(self):
        jobs = load_yaml(ROOT / ".github/workflows/pipeline.yml")["jobs"]
        export_step = next(step for step in jobs["audit"]["steps"] if "reports/images.tar" in step.get("run", ""))
        self.assertIn("vars.ENABLE_PUBLISH == 'true'", export_step["if"])
        self.assertEqual(export_step["if"], jobs["publish"]["if"])

    def test_gitlab_includes_and_references_exist(self):
        root_entry = load_yaml(ROOT / ".gitlab-ci.yml")
        definitions = {}
        pending = [ROOT / item["local"] for item in root_entry["include"]]
        while pending:
            path = pending.pop()
            self.assertTrue(path.is_file(), path)
            content = load_yaml(path)
            definitions.update(content)
            pending.extend(ROOT / item["local"] for item in content.get("include", []))
        for step in definitions["audit"]["script"]:
            if isinstance(step, list):
                template, attribute = step
                self.assertIn(attribute, definitions[template])
        self.assertEqual(definitions["publish"]["needs"][0]["job"], "audit")
        self.assertIn("CI_COMMIT_REF_PROTECTED", definitions["publish"]["rules"][0]["if"])

    def test_ci_bash_scripts_exist(self):
        paths = [ROOT / ".github/workflows/pipeline.yml", ROOT / ".github/actions/devsecops/action.yml",
                 *sorted((ROOT / "pipelines/gitlab-ci").rglob("*.yml"))]
        for path in paths:
            for script in re.findall(r"bash (scripts/[\w-]+\.sh)", path.read_text(encoding="utf-8")):
                self.assertTrue((ROOT / script).is_file(), f"{path}: {script}")

    def test_local_pipeline_does_not_publish_or_sign(self):
        pipeline = (ROOT / "scripts/pipeline-local.sh").read_text(encoding="utf-8")
        self.assertNotIn("run-sign.sh", pipeline)
        self.assertNotIn("run-publish.sh", pipeline)
        self.assertLess(pipeline.index("run-sbom.sh"), pipeline.index("run-gating.sh"))


if __name__ == "__main__":
    unittest.main()