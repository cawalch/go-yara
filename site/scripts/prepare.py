"""Run the displayed examples and derive reference data from one Go revision."""
import argparse
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

SITE = Path(__file__).resolve().parents[1]
ROOT = SITE.parent


def run(args, cwd, **kwargs):
    return subprocess.check_output(args, cwd=cwd, text=True, **kwargs)


def prepare(ref, check_only):
    with tempfile.TemporaryDirectory(prefix="go-yara-docs-") as directory:
        temp = Path(directory)
        if ref == "HEAD":
            source = ROOT
            version = "main"
        else:
            if not re.fullmatch(r"v\d+\.\d+\.\d+", ref):
                raise ValueError("Use HEAD or a stable vMAJOR.MINOR.PATCH tag")
            source = temp / "source"
            source.mkdir()
            archive = subprocess.check_output(["git", "archive", ref], cwd=ROOT)
            with tarfile.open(fileobj=io.BytesIO(archive)) as files:
                files.extractall(source, filter="data")
            version = ref
        env = {**os.environ, "GOWORK": "off"}
        outputs = {"quickstart": "greeting\n", "reuse": "false\ntrue\n",
                   "modules": "true\n", "serialization": "true\n"}
        for name in ['evidence', 'evidence-key', 'results', 'blocks', 'externals', 'custom-module', 'compilation', 'cancellation', 'patterns', 'telemetry', 'hook-control', 'semantic']:
            outputs[name] = (SITE / "examples" / name / "output.txt").read_text()
        for name, expected in outputs.items():
            output = run(["go", "run", str(SITE / "examples" / name / "main.go")], source, env=env)
            if output != expected:
                raise ValueError(f"{ref}: {name}: expected {expected!r}, got {output!r}")
            print(f"{ref}: {name} example passed", flush=True)
        catalog = json.loads(run(["go", "run", str(SITE / "examples/catalog/main.go")], source, env=env))
        if catalog["format"] >= 22:
            capture_examples = {
                "dns-failure": ("testdata/service.pcap", 'required_service_dns_failure name="api.example" resolver=192.0.2.53:53 rcode=3 query_frame=1 reply_frame=2\nrequired_service_dns_failure name="api.example" resolver=192.0.2.53:53 rcode=2 query_frame=3 reply_frame=4\n'),
                "http-hunts": ("testdata/hunts.pcap", 'unexpected_server_webhook_post frame=2 time_ns=1700000000002469134 flow=0 stream=0 source=192.0.2.10 POST webhook.site\nunapproved_decoy_route_access frame=11 time_ns=1700000000013580237 flow=5 stream=3 source=192.0.2.12 GET app.example\n'),
                "update-review": ("entities.pcap", (source / "examples/pcap/update-review/entity-output.txt").read_text()),
            }
            for name, (fixture, expected) in capture_examples.items():
                output = run(["go", "run", f"./examples/pcap/{name}",
                              f"./examples/pcap/{name}/{fixture}"], source, env=env)
                if output != expected:
                    raise ValueError(f"{ref}: {name}: expected {expected!r}, got {output!r}")
                print(f"{ref}: {name} capture example passed", flush=True)
            run(["go", "test", "./compiler", "-run", "^TestPCAP(Example|Name|Triage)Rules$"], source, env=env)
            run(["go", "test", "./compiler", "./internal/rulecompare",
                 "-run", "^(TestPCAPTransactionRules|TestPCAPConfigResponseExample|TestComparePCAP|TestCompareCorpus.*)$"], source, env=env)
        binary = temp / "go-yara"
        if catalog["format"] >= 22:
            run(["go", "install", "./cmd/go-yara"], source, env={**env, "GOBIN": str(temp)})
            banner = run([str(binary), "--version"], source, stderr=subprocess.STDOUT)
            if not banner.startswith("go-yara version "):
                raise ValueError(f"Unexpected installed CLI version: {banner!r}")
        else:
            run(["go", "build", "-o", str(binary), "./cmd"], source, env=env)
        if catalog["format"] >= 22:
            config = "examples/pcap/config-response"
            for capture, expected in [("tampered.pcap", f"tampered_config_response {config}/tampered.pcap\n"), ("unrelated.pcap", "")]:
                output = run([str(binary), f"{config}/config.yar", f"{config}/{capture}"], source, env=env)
                if output != expected:
                    raise ValueError(f"{ref}: {capture}: expected {expected!r}, got {output!r}")
            dependency = run(["go", "list", "-m", "-f", "{{.Dir}}", "github.com/cawalch/go-pcap"], source, env=env).strip()
            fixtures = Path(dependency) / "testdata/deployments"
            watched = run(["go", "run", "./examples/pcap/dns-watch", str(fixtures / "iot.pcapng")], source, env=env)
            if watched != 'watched_dns_question packet=2 flow=2 name="collector.example"\n':
                raise ValueError(f"Unexpected DNS watch output: {watched!r}")
            proxy = str(fixtures / "proxy.pcapng")
            tls = run([str(binary), "examples/pcap/tls.yar", proxy], source, env=env)
            if tls.split() != ["tls_name_evidence_missing", proxy]:
                raise ValueError(f"Unexpected TLS capture output: {tls!r}")
            triage = run([str(binary), "examples/pcap/tls-triage.yar", proxy], source, env=env)
            if triage:
                raise ValueError(f"Missing certificates must not produce TLS triage matches: {triage!r}")
            print(f"{ref}: DNS watch and TLS capture examples passed", flush=True)
        cli_env = {**env, "PATH": str(temp) + os.pathsep + env["PATH"]}
        output = run(["sh", str(SITE / "examples/cli.sh")], temp, env=cli_env)
        lines = output.splitlines()
        if len(lines) != 2 or "greeting" not in lines[0]:
            raise ValueError(f"Unexpected CLI output: {output}")
        hit = json.loads(lines[1])
        if hit["rule"] != "greeting" or hit["matches"][0]["offset"] != 0:
            raise ValueError(f"Unexpected CLI match: {hit}")
        occurrence_flag = "--literal-occurrences" if catalog["format"] >= 22 else "--streaming"
        occurrences = run([str(binary), "greeting.yar", occurrence_flag, "--chunk-size", "1024", "sample.txt"], temp, env=cli_env)
        if "Rule: greeting, Pattern: $text, Offset: 0, Length: 5" not in occurrences:
            raise ValueError(f"{ref}: missing literal occurrence at offset 0: {occurrences!r}")
        for mode in ["compile", "lex", "parse"]:
            run([str(binary), "greeting.yar", f"--mode={mode}"], temp, env=cli_env)
        directory_output = run(["sh", str(SITE / "examples/cli-directory.sh")], temp, env=cli_env)
        records = [json.loads(line) for line in directory_output.splitlines()]
        if len(records) != 2 or {r["target"] for r in records} != {"cli-samples/one.txt", "cli-samples/nested/two.txt"}:
            raise ValueError("Directory scan did not return both files")
        if any(r["rule"] != "document" or r["tags"] != ["inventory"] or r["meta"]["category"] != "example" for r in records):
            raise ValueError("Directory scan lost rule metadata")
        (temp / "clean.txt").write_text("clean")
        clean = subprocess.run([str(binary), "greeting.yar", "--json", "clean.txt"], cwd=temp, env=cli_env, capture_output=True, text=True)
        if clean.returncode != 0 or clean.stdout:
            raise ValueError("No-match CLI contract changed")
        (temp / "invalid.yar").write_text("rule invalid { condition: }")
        invalid = subprocess.run([str(binary), "invalid.yar", "clean.txt"], cwd=temp, env=cli_env, capture_output=True, text=True)
        if invalid.returncode != 1 or not invalid.stderr:
            raise ValueError("CLI error contract changed")
        print(f"{ref}: CLI examples and exit-status checks passed", flush=True)
        help_result = subprocess.run([str(binary), "--help"], capture_output=True, text=True, env=env)
        help_text = help_result.stdout + help_result.stderr
        if "Usage: go-yara" not in help_text or "-streaming" not in help_text:
            raise ValueError("CLI help could not be generated")
        if check_only:
            return
        if version == "main":
            raise ValueError("Published reference data must use a release tag")
        review = json.loads((SITE / "reviews.json").read_text())
        if version not in review or len(review[version]["pages"]) != 9:
            raise ValueError(f"Review all nine pages for {version} and record it in site/reviews.json before publishing")
        go_version = re.search(r"^go ([\d.]+)$", (source / "go.mod").read_text(), re.M)[1]
        changelog = (source / "CHANGELOG.md").read_text()
        release_section = re.search(r"^## \[" + re.escape(version) + r"\] - (\S+)\n(.*?)(?=^## \[|\Z)", changelog, re.M | re.S)
        if not release_section:
            raise ValueError(f"No dated changelog section for {version}")
        serialization = (source / "compiler/serialization.go").read_text()
        range_guard = re.search(r"if version < (\d+) \|\| version > compiledProgramVersion \{", serialization)
        if range_guard:
            readable_formats = list(range(int(range_guard[1]), catalog["format"] + 1))
        else:
            reader_guard = re.search(r"if (version != .*?) \{", serialization)
            if not reader_guard or "compiledProgramVersion" not in reader_guard[1]:
                raise ValueError("Serialization reader changed; update the reference extraction after review")
            readable_formats = sorted({catalog["format"], *map(int, re.findall(r"version != (\d+)", reader_guard[1]))})
        generated = SITE / "src/generated"
        generated.mkdir(parents=True, exist_ok=True)
        metadata = {"version": version, "goVersion": go_version,
                    "commit": run(["git", "rev-parse", ref + "^{commit}"], ROOT).strip(),
                    "date": release_section[1], "readableFormats": readable_formats, **catalog}
        (generated / "release.json").write_text(json.dumps(metadata, indent=2) + "\n")
        (generated / "cli.txt").write_text(help_text)
        print(f"Generated reference for {version}, format {catalog['format']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--check-only", action="store_true")
    arguments = parser.parse_args()
    prepare(arguments.ref, arguments.check_only)
