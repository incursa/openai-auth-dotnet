"""Regression tests for direct dependencies, independent of transitive resolution."""
from copy import deepcopy
from pathlib import Path
import runpy
import unittest
import xml.etree.ElementTree as ET

CHECK = runpy.run_path(str(Path(__file__).with_name("check-package-consumer.py")))
CORE = "Incursa.OpenAI.Auth"
FRAMEWORKS = CHECK["FRAMEWORKS"]


class PackageTests(unittest.TestCase):
    def test_portable_dependencies(self):
        versions = {node.get("Include"): node.get("Version")
                    for node in ET.parse(CHECK["ROOT"] / "Directory.Packages.props").iter("PackageVersion")}
        package = {
            "version": "1.2.3",
            "packageDependencies": {
                target: [{"id": name, "version": versions[name]} for name in
                         ("Microsoft.Bcl.Cryptography", "Microsoft.IdentityModel.JsonWebTokens")]
                for target in FRAMEWORKS
            },
            "frameworkReferences": {},
        }
        check = CHECK["check_direct_dependencies"]
        check(CORE, package)
        for mutate in (
            lambda p: p["packageDependencies"]["net8.0"].pop(),
            lambda p: p["packageDependencies"]["net10.0"][0].update(version="1.0.0"),
            lambda p: p["frameworkReferences"].update({"net8.0": ["Microsoft.AspNetCore.App"]}),
        ):
            changed = deepcopy(package)
            mutate(changed)
            with self.assertRaises(ValueError):
                check(CORE, changed)

    def test_aspnetcore_dependency_drift(self):
        package_id = CORE + ".AspNetCore"
        package = {
            "version": "1.2.3",
            "packageDependencies": {
                target: [{"id": CORE, "version": "1.2.3"}] for target in FRAMEWORKS
            },
            "frameworkReferences": {target: ["Microsoft.AspNetCore.App"] for target in FRAMEWORKS},
        }
        check = CHECK["check_direct_dependencies"]
        check(package_id, package)
        for mutate in (
            lambda p: p["packageDependencies"]["net8.0"].pop(),
            lambda p: p["packageDependencies"]["net10.0"].append({"id": "Unexpected", "version": "1"}),
            lambda p: p["packageDependencies"]["net8.0"][0].update(version="1.2.2"),
            lambda p: p["frameworkReferences"].pop("net8.0"),
            lambda p: p["packageDependencies"].pop("net10.0"),
        ):
            changed = deepcopy(package)
            mutate(changed)
            with self.assertRaises(ValueError):
                check(package_id, changed)
