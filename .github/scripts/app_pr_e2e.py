#!/usr/bin/env python3
"""Select PR Compose data and publish reports without executing PR code."""

from datetime import datetime, timedelta, timezone
import hashlib
import html
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile


API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
REPO = os.environ.get("GITHUB_REPOSITORY", "")
MARKER = "<!-- app-pr-e2e-report -->"
COMPOSE_NAMES = {"docker-compose.yml", "docker-compose.yaml"}
CASE_ID = "CLI-LIFECYCLE-01"
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_MEMBER_BYTES = 1024 * 1024
MAX_EVIDENCE_FETCHES = 10
MAX_COMMENT_CHARS = 48000
SCREENSHOT_TAG = "e2e-screenshots"
MAX_SCREENSHOT_BYTES = 5 * 1024 * 1024
MAX_SCREENSHOT_UPLOADS = 10
SCREENSHOT_RETENTION_DAYS = 14
SCREENSHOT_MAX_ASSETS = 300
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
SCREENSHOT_NAME_RE = re.compile(r"^pr-\d+-app-[0-9a-f]{24}-(\d+)-(\d+)\.png$")

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

POLICY_HINTS = {
    "policy_privileged": "Remove `privileged: true` from service definitions.",
    "policy_host_namespace": "Avoid `host` or custom values for `network_mode`, `pid`, `ipc`, and `cgroup`.",
    "policy_docker_socket": "Do not mount `docker.sock`.",
    "policy_docker_api_socket": "Remove `use_api_socket: true`.",
    "policy_host_devices": "Remove host `devices:` mappings.",
    "policy_blocked_capability": "Remove blocked capabilities (`ALL`, `SYS_ADMIN`, `SYS_PTRACE`, `NET_ADMIN`).",
    "policy_security_profile_disabled": "Remove `unconfined` entries from `security_opt`.",
    "policy_blocked_bind_mount": "Use absolute bind mount paths without `.` or `..` segments.",
    "policy_dynamic_mount": "Only `$AppID` / `${AppID}` interpolation is allowed in bind mounts.",
    "policy_local_image_build": "Use a prebuilt `image` instead of `build:`.",
    "policy_image_missing": "Declare a static `image` without `$` variable interpolation.",
    "policy_unsupported_top_level_resource": "Remove unsupported top-level `include`/`configs`/`secrets`/`networks`.",
    "policy_unsupported_service_resource": "Remove unsupported service-level `extends`/`env_file`/`configs`/`secrets`/`networks`/`profiles`.",
}


def clean_text(value):
    text = ANSI_RE.sub("", str(value))
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return CTRL_RE.sub("", text)


def one_line(value, limit=200):
    text = " ".join(clean_text(value).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def tail_text(value, max_lines=25, max_chars=2000):
    lines = clean_text(value).splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    truncated = len(lines) > max_lines
    text = "\n".join(lines[-max_lines:])
    if len(text) > max_chars:
        text = text[-max_chars:]
        truncated = True
    return ("...(truncated)\n" + text) if truncated and text else text


def cell(value, limit=180):
    return html.escape(one_line(value, limit), quote=False).replace("|", "&#124;").replace("`", "&#96;")


def code_cell(value, limit=180):
    return f"<code>{cell(value, limit)}</code>"


def fenced(value, lang="text"):
    text = clean_text(value).rstrip("\n")
    runs = re.findall(r"`+", text)
    fence = "`" * max(3, max((len(r) for r in runs), default=0) + 1)
    return f"{fence}{lang}\n{text}\n{fence}"


def esc_cmd_data(value):
    return clean_text(value).replace("%", "%25").replace("\n", "%0A")


def esc_cmd_prop(value):
    return esc_cmd_data(value).replace(":", "%3A").replace(",", "%2C")


def write_summary(markdown):
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target and markdown:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(markdown.rstrip() + "\n")


def api(path, payload=None, method=None):
    request = urllib.request.Request(
        API + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"],
                 "Accept": "application/vnd.github+json",
                 "Content-Type": "application/json"},
        method=method,
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def pages(path):
    result = []
    for page in range(1, 101):
        batch = api(path + ("&" if "?" in path else "?") + f"per_page=100&page={page}")
        result.extend(batch)
        if len(batch) < 100:
            return result
    raise ValueError("API pagination limit exceeded")


def selected(files):
    apps = {}
    for item in files:
        path = PurePosixPath(item["filename"])
        if len(path.parts) != 3 or path.parts[0] != "Apps" or path.name not in COMPOSE_NAMES:
            continue
        if any(part in {".", ".."} for part in path.parts):
            raise ValueError("Unsafe application path")
        name = str(path)
        apps[name] = {"path": name, "app": path.parts[1],
                      "key": "app-" + hashlib.sha256(name.encode()).hexdigest()[:24],
                      "status": "DELETED" if item["status"] == "removed" else "PENDING"}
    if len(apps) > 100:
        raise ValueError("More than 100 changed Compose files; split the PR")
    return [apps[name] for name in sorted(apps)]


def job_label(app_name):
    label = re.sub(r"[^A-Za-z0-9._-]+", "_", app_name).strip("._-")[:40]
    return label or "app"


def prepare():
    number = os.environ["PR_NUMBER"]
    if not re.fullmatch(r"[1-9][0-9]*", number):
        raise ValueError("Expected a PR number")
    pr = api(f"/repos/{REPO}/pulls/{number}")
    if pr["state"] != "open":
        raise ValueError("PR is not open")
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    if "pull_request" in event and event["pull_request"]["head"]["sha"] != pr["head"]["sha"]:
        raise ValueError("PR changed before preparation; use the newer run")
    files = pages(f"/repos/{REPO}/pulls/{number}/files")
    if len(files) != pr["changed_files"]:
        raise ValueError("Incomplete PR file list")
    apps = selected(files)
    root = Path("out/app-e2e")
    root.mkdir(parents=True, exist_ok=True)
    for app in apps:
        if app["status"] == "DELETED":
            continue
        source = api(f"/repos/{REPO}/contents/{urllib.parse.quote(app['path'], safe='/')}?ref={pr['head']['sha']}")
        if source.get("type") != "file" or source.get("size", 0) not in range(1, 4 * 1024 * 1024 + 1):
            raise ValueError("Compose must be a regular file of at most 4 MiB")
        import base64
        data = base64.b64decode(source["content"], validate=False)
        if len(data) != source["size"]:
            # GitHub's Contents API omits inline content for large files.
            raise ValueError("Compose exceeds GitHub inline-content limit")
        target = root / app["key"]
        target.mkdir()
        (target / "compose.yaml").write_bytes(data)
    manifest = {"pr": int(number), "sha": pr["head"]["sha"], "apps": apps}
    (root / "manifest.json").write_text(json.dumps(manifest))
    matrix = {"include": [{"key": app["key"], "label": job_label(app["app"])}
                          for app in apps if app["status"] == "PENDING"]}
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        output.write("matrix=" + json.dumps(matrix) + "\n")
        output.write("has-apps=" + str(bool(matrix["include"])).lower() + "\n")


def download_artifact(artifact, max_bytes=MAX_ARTIFACT_BYTES):
    # Download data only. Never extract archive paths or execute artifact contents.
    class ArtifactRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, request, fp, code, msg, headers, newurl):
            redirected = super().redirect_request(request, fp, code, msg, headers, newurl)
            if redirected is not None:
                redirected.remove_header("Authorization")
                if urllib.parse.urlparse(newurl).scheme != "https":
                    raise ValueError("Artifact redirect must use HTTPS")
            return redirected

    request = urllib.request.Request(
        API + f"/repos/{REPO}/actions/artifacts/{artifact['id']}/zip",
        headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"]},
    )
    with urllib.request.build_opener(ArtifactRedirect()).open(request, timeout=60) as response:
        data = response.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("Artifact archive exceeds report size limit")
    return data


def read_zip_member(archive, name, max_bytes=MAX_MEMBER_BYTES):
    matches = [info for info in archive.infolist() if info.filename == name]
    if len(matches) != 1 or matches[0].file_size > max_bytes:
        return None
    return archive.read(matches[0])


def manifest_from_artifact(artifact):
    with zipfile.ZipFile(io.BytesIO(download_artifact(artifact))) as archive:
        raw = read_zip_member(archive, "manifest.json", max_bytes=128 * 1024)
        if raw is None:
            raise ValueError("Invalid manifest")
        return json.loads(raw)


def validation_from_artifact(artifact):
    results = {}
    try:
        with zipfile.ZipFile(io.BytesIO(download_artifact(artifact, max_bytes=4 * 1024 * 1024))) as archive:
            for info in archive.infolist():
                if not re.fullmatch(r"app-[0-9a-f]{24}\.json", info.filename) or info.file_size > 128 * 1024:
                    continue
                payload = json.loads(archive.read(info))
                if isinstance(payload, dict) and isinstance(payload.get("errors"), list):
                    key = info.filename[:-5]
                    results[key] = [str(err) for err in payload["errors"]]
    except (urllib.error.URLError, zipfile.BadZipFile, ValueError, KeyError, OSError):
        return {}
    return results


def parse_container_state(raw_stdout):
    text = raw_stdout.strip()
    if not text:
        return None
    decoder = json.JSONDecoder()
    try:
        state, idx = decoder.raw_decode(text)
    except ValueError:
        return one_line(text, 200)
    if not isinstance(state, dict):
        return None
    rest = text[idx:].strip().split(None, 1)
    restarts = rest[0] if rest and rest[0].isdigit() else None
    parts = []
    if state.get("Status"):
        parts.append(f"status={state['Status']}")
    if state.get("ExitCode") is not None:
        parts.append(f"exit_code={state['ExitCode']}")
    if restarts is not None:
        parts.append(f"restarts={restarts}")
    if state.get("OOMKilled"):
        parts.append("oom_killed=true")
    if state.get("Error"):
        parts.append(f"error={one_line(state['Error'], 120)}")
    if len(rest) == 2:
        try:
            ports = json.loads(rest[1])
            if isinstance(ports, dict) and ports:
                mapped = []
                for cport, binds in sorted(ports.items()):
                    if isinstance(binds, list) and binds:
                        hosts = ",".join(dict.fromkeys(str(b.get("HostPort", "")) for b in binds if isinstance(b, dict) and b.get("HostPort")))
                        if hosts:
                            mapped.append(f"{cport}->{hosts}")
                if mapped:
                    parts.append("ports=" + ",".join(mapped[:4]))
        except ValueError:
            pass
    return ", ".join(parts) if parts else None


def read_json_member(archive, name, max_bytes=64 * 1024):
    raw = read_zip_member(archive, name, max_bytes=max_bytes)
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def parse_case_end(archive):
    info = {}
    events_raw = read_zip_member(archive, "events.jsonl")
    if not events_raw:
        return info
    for line in events_raw.decode("utf-8", errors="replace").splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if isinstance(ev, dict) and ev.get("type") == "case_end":
            info["verdict"] = str(ev.get("verdict") or "")
            info["reason"] = str(ev.get("reason") or "")
            raw_dt = ev.get("dt")
            if isinstance(raw_dt, int) and not isinstance(raw_dt, bool) and raw_dt >= 0:
                info["duration_s"] = raw_dt
            elif isinstance(raw_dt, str) and raw_dt.isdigit():
                info["duration_s"] = int(raw_dt)
    return info


def parse_evidence_zip(data):
    info = {}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        info.update(parse_case_end(archive))
        inv_raw = read_zip_member(archive, f"{CASE_ID}/investigation.jsonl")
        if inv_raw:
            for line in inv_raw.decode("utf-8", errors="replace").splitlines():
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if isinstance(ev, dict):
                    if ev.get("event") == "browser_navigation" or (ev.get("event") == "browser_verification" and ev.get("status") in {"passed", "failed"}):
                        info["browser_navigated"] = True
                    if ev.get("event") == "scenario":
                        pf = ev.get("primary_failure") if isinstance(ev.get("primary_failure"), dict) else {}
                        info["phase"] = str(pf.get("phase") or ev.get("phase") or "")
                        info["category"] = str(ev.get("error_category") or pf.get("reason") or "")
        task_raw = read_zip_member(archive, f"{CASE_ID}/install-task.json", max_bytes=128 * 1024)
        if task_raw:
            try:
                task = json.loads(task_raw)
                diag = task.get("diagnostic") if isinstance(task.get("diagnostic"), dict) else {}
                if diag.get("category") and not info.get("category"):
                    info["category"] = str(diag["category"])
                info["install_state"] = str(task.get("state") or "")
            except ValueError:
                pass
        cleanup_raw = read_zip_member(archive, f"{CASE_ID}/cleanup.json", max_bytes=64 * 1024)
        if cleanup_raw:
            try:
                cleanup = json.loads(cleanup_raw)
                if isinstance(cleanup, dict):
                    info["cleanup"] = (f"app_removed={bool(cleanup.get('application_removed'))}, "
                                       f"files_removed={bool(cleanup.get('private_files_removed'))}")
            except ValueError:
                pass
        diag_raw = read_zip_member(archive, f"{CASE_ID}/failure-diagnostics.json")
        if diag_raw:
            try:
                diag = json.loads(diag_raw)
                observations = diag.get("observations") if isinstance(diag, dict) else []
                states, logs = [], []
                for obs in observations if isinstance(observations, list) else []:
                    if not isinstance(obs, dict):
                        continue
                    kind = obs.get("kind")
                    stdout = str(obs.get("stdout") or "")
                    stderr = str(obs.get("stderr") or "")
                    if kind == "originating_command":
                        try:
                            parsed = json.loads(stdout)
                            if isinstance(parsed, dict) and parsed.get("error"):
                                info["task_error"] = str(parsed["error"])
                        except ValueError:
                            pass
                        if stderr.strip():
                            info["command_stderr"] = tail_text(stderr, max_lines=20, max_chars=1500)
                    elif kind == "container_state" and stdout.strip():
                        formatted = parse_container_state(stdout)
                        if formatted:
                            states.append(formatted)
                    elif kind == "container_logs" and stdout.strip() and len(logs) < 2:
                        logs.append(tail_text(stdout, max_lines=25, max_chars=2000))
                if states:
                    info["container_states"] = states[:4]
                if logs:
                    info["container_logs"] = logs
            except ValueError:
                pass
        if info.get("browser_navigated"):
            for candidate in (f"{CASE_ID}/application-browser.png", f"{CASE_ID}/resource-1.png"):
                png = read_zip_member(archive, candidate, max_bytes=MAX_SCREENSHOT_BYTES)
                if png and png.startswith(PNG_MAGIC):
                    info["screenshot_png"] = png
                    break
        category = info.get("category", "")
        if not any(info.get(k) for k in ("task_error", "command_stderr", "container_logs")) and not category.startswith("policy_"):
            runlog_raw = read_zip_member(archive, f"{CASE_ID}/run.log", max_bytes=256 * 1024)
            if runlog_raw:
                info["run_log_tail"] = tail_text(runlog_raw.decode("utf-8", errors="replace"), max_lines=12, max_chars=1200)
    return info


def evidence_from_artifact(artifact):
    try:
        return parse_evidence_zip(download_artifact(artifact))
    except (urllib.error.URLError, zipfile.BadZipFile, ValueError, KeyError, OSError):
        return {}


def parse_pass_evidence_zip(data):
    info = {}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        case_end = parse_case_end(archive)
        if "verdict" in case_end:
            info["verdict"] = case_end["verdict"]
        if "duration_s" in case_end:
            info["duration_s"] = case_end["duration_s"]
        readiness = read_json_member(archive, f"{CASE_ID}/readiness.json")
        if readiness:
            info["readiness"] = {
                "app_id": readiness["app_id"] if isinstance(readiness.get("app_id"), str) else "",
                "application_status": readiness["application_status"] if isinstance(readiness.get("application_status"), str) else "",
                "installation_status": readiness["installation_status"] if isinstance(readiness.get("installation_status"), str) else "",
                "readiness_mode": readiness["readiness_mode"] if isinstance(readiness.get("readiness_mode"), str) else "",
            }
        # Never extract origin/host fields from application-browser.json (they carry the guest LAN IP).
        app_browser = read_json_member(archive, f"{CASE_ID}/application-browser.json")
        if app_browser:
            port = app_browser.get("entry_port")
            entry_port = port if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535 else None
            visible = app_browser.get("expected_content_visible")
            info["browser"] = {
                "status": "verified",
                "app_id": app_browser["app_id"] if isinstance(app_browser.get("app_id"), str) else "",
                "service": app_browser["service"] if isinstance(app_browser.get("service"), str) else "",
                "entry_port": entry_port,
                "expected_content_visible": visible if isinstance(visible, bool) else None,
            }
        else:
            browser = read_json_member(archive, f"{CASE_ID}/browser.json")
            if browser and browser.get("status") == "skipped":
                reason = browser.get("reason")
                info["browser"] = {
                    "status": "skipped",
                    "reason": reason if isinstance(reason, str) else "",
                }
        lifecycle = read_json_member(archive, f"{CASE_ID}/lifecycle.json")
        if lifecycle:
            lc_keys = ("installed", "stopped", "started", "restarted", "uninstalled", "containers_removed")
            parsed_lc = {k: lifecycle[k] for k in lc_keys if isinstance(lifecycle.get(k), bool)}
            if parsed_lc:
                info["lifecycle"] = parsed_lc
        restart = read_json_member(archive, f"{CASE_ID}/restart-transition.json")
        if restart:
            containers = restart.get("containers")
            advanced = restart.get("all_start_times_advanced")
            parsed_restart = {
                "containers": containers if isinstance(containers, int) and not isinstance(containers, bool) and containers >= 0 else None,
                "all_start_times_advanced": advanced if isinstance(advanced, bool) else None,
            }
            if parsed_restart["containers"] is not None or parsed_restart["all_start_times_advanced"] is not None:
                info["restart"] = parsed_restart
        cleanup = read_json_member(archive, f"{CASE_ID}/cleanup.json")
        if cleanup:
            parsed_cleanup = {k: cleanup[k] for k in ("application_removed", "private_files_removed") if isinstance(cleanup.get(k), bool)}
            if parsed_cleanup:
                info["cleanup"] = parsed_cleanup
        if info.get("browser", {}).get("status") != "skipped":
            png = read_zip_member(archive, f"{CASE_ID}/application-browser.png", max_bytes=MAX_SCREENSHOT_BYTES)
            if png and png.startswith(PNG_MAGIC):
                info["screenshot_png"] = png
    return info


def pass_evidence_from_artifact(artifact):
    if (artifact.get("size_in_bytes") or 0) > MAX_ARTIFACT_BYTES:
        return {}
    try:
        return parse_pass_evidence_zip(download_artifact(artifact))
    except (urllib.error.URLError, zipfile.BadZipFile, ValueError, KeyError, OSError):
        return {}


def ensure_screenshot_release(default_branch=None):
    try:
        return api(f"/repos/{REPO}/releases/tags/{urllib.parse.quote(SCREENSHOT_TAG, safe='')}")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
    payload = {
        "tag_name": SCREENSHOT_TAG,
        "name": "E2E Screenshots (auto-managed)",
        "body": "Auto-managed browser screenshots embedded in Application PR E2E comments. Old assets are pruned automatically.",
        "draft": False,
        "prerelease": True,
        "generate_release_notes": False,
    }
    if default_branch:
        payload["target_commitish"] = default_branch
    try:
        return api(f"/repos/{REPO}/releases", payload, method="POST")
    except urllib.error.HTTPError as exc:
        if exc.code == 422:
            return api(f"/repos/{REPO}/releases/tags/{urllib.parse.quote(SCREENSHOT_TAG, safe='')}")
        raise


def delete_release_asset(asset_id):
    request = urllib.request.Request(
        API + f"/repos/{REPO}/releases/assets/{asset_id}",
        headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"],
                 "Accept": "application/vnd.github+json"},
        method="DELETE",
    )
    try:
        with urllib.request.urlopen(request, timeout=30):
            pass
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise


def publish_screenshots(pr_number, run, pending_pngs, default_branch=None):
    if not pending_pngs or run["repository"].get("private"):
        return {}
    urls = {}
    try:
        release = ensure_screenshot_release(default_branch)
        release_id = release["id"]
        upload_base = release["upload_url"].split("{", 1)[0]
        if urllib.parse.urlparse(upload_base).scheme != "https":
            raise ValueError("Release upload URL must use HTTPS")
        existing = pages(f"/repos/{REPO}/releases/{release_id}/assets")
        for key, png in list(pending_pngs.items())[:MAX_SCREENSHOT_UPLOADS]:
            name = f"pr-{pr_number}-{key}-{run['id']}-{run['run_attempt']}.png"
            for old in existing:
                if old.get("name") == name:
                    delete_release_asset(old["id"])
            request = urllib.request.Request(
                f"{upload_base}?name={urllib.parse.quote(name)}",
                data=png,
                headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"],
                         "Accept": "application/vnd.github+json",
                         "Content-Type": "image/png",
                         "Content-Length": str(len(png))},
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=60) as response:
                uploaded = json.load(response)
            dl_url = uploaded.get("browser_download_url", "")
            if urllib.parse.urlparse(dl_url).scheme == "https":
                urls[key] = dl_url
                prefix = f"pr-{pr_number}-{key}-"
                current_ver = (int(run["id"]), int(run["run_attempt"]))
                kept_existing = []
                for old in existing:
                    old_name = str(old.get("name", ""))
                    if old.get("id") != uploaded.get("id") and old_name.startswith(prefix) and old_name != name:
                        match = SCREENSHOT_NAME_RE.fullmatch(old_name)
                        if match and (int(match[1]), int(match[2])) > current_ver:
                            kept_existing.append(old)
                            continue
                        delete_release_asset(old["id"])
                    elif old_name != name:
                        kept_existing.append(old)
                existing = kept_existing
                existing.append(uploaded)
        cutoff = datetime.now(timezone.utc) - timedelta(days=SCREENSHOT_RETENTION_DAYS)
        managed = [a for a in existing if SCREENSHOT_NAME_RE.fullmatch(str(a.get("name", "")))]
        kept = []
        for asset in managed:
            created = asset.get("created_at") or ""
            try:
                ts = datetime.fromisoformat(created.replace("Z", "+00:00"))
            except ValueError:
                kept.append(asset)
                continue
            if ts < cutoff:
                delete_release_asset(asset["id"])
            else:
                kept.append(asset)
        if len(kept) > SCREENSHOT_MAX_ASSETS:
            kept.sort(key=lambda a: a.get("created_at") or "")
            for asset in kept[:-SCREENSHOT_MAX_ASSETS]:
                delete_release_asset(asset["id"])
    except (urllib.error.URLError, ValueError, KeyError, OSError) as exc:
        print(f"Warning: skipping screenshot upload/prune: {one_line(exc, 200)}")
    return urls


def validate():
    import yaml
    root = Path("out/app-e2e")
    manifest = json.loads((root / "manifest.json").read_text())
    reports = Path("out/app-e2e-validation")
    reports.mkdir(parents=True, exist_ok=True)
    failed_count = 0
    summary_rows = []
    detail_blocks = []
    for app in manifest["apps"]:
        if app["status"] == "DELETED":
            continue
        path = root / app["key"] / "compose.yaml"
        errors = []
        line = None
        data = None
        try:
            data = yaml.safe_load(path.read_bytes())
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            mark = getattr(exc, "problem_mark", None)
            problem = getattr(exc, "problem", None) or str(exc)
            if mark is not None:
                line = mark.line + 1
                errors.append(f"Invalid YAML (line {line}, col {mark.column + 1}): {problem}")
            else:
                errors.append(f"Invalid YAML: {problem}")
        if not errors:
            if not isinstance(data, dict) or not isinstance(data.get("services"), dict) or not data["services"]:
                errors.append("Compose must define services")
            else:
                for svc_name, service in data["services"].items():
                    if not isinstance(service, dict):
                        errors.append(f"Invalid service definition: {svc_name}")
                        continue
                    bad = [k for k in ("build", "env_file", "extends") if k in service]
                    if bad:
                        errors.append(f"Service '{svc_name}' uses unsupported field(s): {', '.join(bad)} (must be self-contained)")
                if "include" in data:
                    errors.append("Compose include is not supported")
        if not errors:
            try:
                result = subprocess.run(
                    ["docker", "compose", "--project-name", "app-e2e", "-f", str(path), "config", "-q"],
                    capture_output=True, text=True, timeout=60,
                )
            except subprocess.TimeoutExpired:
                errors.append("docker compose config timed out after 60s")
            else:
                if result.returncode:
                    detail = (result.stderr or result.stdout or "").strip()
                    detail = detail.replace(str(path.resolve()), app["path"]).replace(str(path), app["path"])
                    detail = tail_text(detail, max_lines=15, max_chars=1500)
                    errors.append(f"docker compose config failed:\n{detail}" if detail else "docker compose config failed")
        record = {"path": app["path"], "errors": errors}
        if line is not None:
            record["line"] = line
        (reports / (app["key"] + ".json")).write_text(json.dumps(record))
        if errors:
            first = one_line(errors[0], 300)
            print(f"FAIL {app['path']}: " + "; ".join(one_line(e, 300) for e in errors))
            loc = f"file={esc_cmd_prop(app['path'])}" + (f",line={line}" if line else "")
            print(f"::error {loc}::{esc_cmd_data(first)}")
            summary_rows.append(f"| {code_cell(app['path'])} | ❌ FAIL | {code_cell(first, 200)} |")
            detail_blocks.append(f"<details open>\n<summary>{code_cell(app['path'])}</summary>\n\n{fenced(chr(10).join(errors))}\n</details>")
            failed_count += 1
        else:
            print(f"PASS {app['path']}")
            summary_rows.append(f"| {code_cell(app['path'])} | ✅ PASS | - |")
    total_count = len(summary_rows)
    if total_count == 0:
        headline = "No Compose files selected for validation."
    elif failed_count:
        headline = f"{failed_count} of {total_count} Compose file(s) failed validation."
    else:
        headline = f"All {total_count} Compose file(s) passed validation."
    summary = ["## Compose Validation", "", headline, "", "| Application | Result | Error |", "| --- | --- | --- |", *summary_rows]
    if detail_blocks:
        summary.extend(["", "### Details", "", *detail_blocks])
    write_summary("\n".join(summary))
    if failed_count:
        raise SystemExit("Selected Compose validation failed; no VM tests were started")


def format_duration(seconds):
    if seconds is None or seconds < 0:
        return None
    if seconds < 60:
        return f"{seconds}s"
    return f"{seconds // 60}m {seconds % 60}s" if seconds % 60 else f"{seconds // 60}m"


def job_duration_s(job):
    started, completed = job.get("started_at"), job.get("completed_at")
    if not started or not completed:
        return None
    try:
        t0 = datetime.fromisoformat(started.replace("Z", "+00:00"))
        t1 = datetime.fromisoformat(completed.replace("Z", "+00:00"))
        return max(0, int((t1 - t0).total_seconds()))
    except ValueError:
        return None


def summarize_failure(ev):
    category = ev.get("category", "")
    reason = ev.get("reason", "")
    if reason.startswith(f"{CASE_ID}: "):
        reason = reason[len(CASE_ID) + 2:]
    if ev.get("task_error"):
        verb = "Install failed" if ev.get("install_state") == "failed" else "Task failed"
        prefix = f"{verb} ({category}): " if category else f"{verb}: "
        return prefix + one_line(ev["task_error"], 160)
    if ev.get("container_states") and category == "application_state_timeout":
        return f"Did not reach running ({ev['container_states'][0]})"
    if category in POLICY_HINTS:
        return f"Policy rejected ({category})"
    if reason and category and category not in reason and category != "unclassified_failure":
        return f"{reason} ({category})"
    return reason or category or "See job logs"


def format_detail_block(app_path, app_name, status_label, duration, job_url, artifact_url, screenshot_url, ev, is_open):
    tag = "<details open>" if is_open else "<details>"
    suffix = f" ({duration})" if duration else ""
    lines = [tag, f"<summary>{code_cell(app_path)} — {html.escape(status_label + suffix)}</summary>", ""]
    if ev.get("phase"):
        lines.append(f"- **Phase:** {code_cell(ev['phase'], 200)}")
    if ev.get("reason"):
        lines.append(f"- **Reason:** {code_cell(ev['reason'], 300)}")
    if ev.get("category"):
        hint = POLICY_HINTS.get(ev["category"])
        extra = f" — {hint}" if hint else ""
        lines.append(f"- **Category:** {code_cell(ev['category'], 120)}{extra}")
    if ev.get("container_states"):
        lines.append(f"- **Container:** {code_cell(' | '.join(ev['container_states']), 300)}")
    if ev.get("cleanup"):
        lines.append(f"- **Cleanup:** {code_cell(ev['cleanup'], 120)}")
    links = []
    if job_url:
        links.append(f"[View job log]({job_url})")
    if artifact_url:
        links.append(f"[Download artifact]({artifact_url})")
    if links:
        lines.append("- **Links:** " + " · ".join(links))
    if ev.get("task_error"):
        lines.extend(["", "**Task error:**", fenced(tail_text(ev["task_error"], max_lines=15, max_chars=1500))])
    elif ev.get("command_stderr"):
        lines.extend(["", "**Command stderr:**", fenced(ev["command_stderr"])])
    for idx, log in enumerate(ev.get("container_logs", []), start=1):
        heading = "**Container logs (tail):**" if len(ev["container_logs"]) == 1 else f"**Container logs #{idx} (tail):**"
        lines.extend(["", heading, fenced(log)])
    if screenshot_url:
        alt = cell(f"{app_name} browser screenshot", 100).replace("[", "").replace("]", "")
        lines.extend(["", "**Browser screenshot:**", "", f"![{alt}]({screenshot_url})"])
    if ev.get("run_log_tail"):
        lines.extend(["", "**Step trace (tail):**", fenced(ev["run_log_tail"])])
    if not any(ev.get(k) for k in ("phase", "reason", "category", "task_error", "command_stderr", "container_logs", "run_log_tail")) and not screenshot_url:
        lines.extend(["", "_No structured diagnostics found in artifact; check the job log._"])
    lines.append("</details>")
    return "\n".join(lines)


def summarize_pass(ev, dur):
    lc = ev.get("lifecycle") or {}
    readiness = ev.get("readiness") or {}
    browser = ev.get("browser") or {}
    cleanup = ev.get("cleanup") or {}
    stages = []
    if lc.get("installed") is True or readiness.get("installation_status") == "completed":
        stages.append("install")
    if readiness.get("application_status") == "running":
        stages.append("ready")
    if browser.get("status") == "verified":
        port = browser.get("entry_port")
        if browser.get("expected_content_visible") is False:
            stages.append(f"UI (port {port}, unconfirmed)" if port is not None else "UI (unconfirmed)")
        else:
            stages.append(f"UI (port {port})" if port is not None else "UI")
    elif browser.get("status") == "skipped":
        reason = browser.get("reason") or ""
        if reason == "x_casaos_ui_entry_not_declared":
            stages.append("UI skipped (no entry)")
        elif reason:
            stages.append(f"UI skipped ({code_cell(reason, 40)})")
        else:
            stages.append("UI skipped")
    if all(lc.get(k) is True for k in ("stopped", "started", "restarted", "uninstalled")):
        stages.append("lifecycle")
    else:
        done = [name for name, key in (("stop", "stopped"), ("start", "started"), ("restart", "restarted"), ("uninstall", "uninstalled")) if lc.get(key) is True]
        if done:
            stages.append("/".join(done))
    if isinstance(cleanup, dict) and cleanup.get("application_removed") is True and cleanup.get("private_files_removed") is True:
        stages.append("cleanup")
    base = " · ".join(stages) if stages else "Passed"
    return f"{base} ({dur})" if dur else base


def format_pass_block(app_path, app_name, dur, shot_url, ev, collapsed):
    lc = ev.get("lifecycle") or {}
    readiness = ev.get("readiness") or {}
    browser = ev.get("browser") or {}
    restart = ev.get("restart") or {}
    cleanup = ev.get("cleanup")
    checks = []
    app_id = readiness.get("app_id") or browser.get("app_id") or ""
    if lc.get("installed") is True or readiness.get("installation_status") == "completed":
        checks.append("- ✅ **Install:** completed" + (f" ({code_cell(app_id, 80)})" if app_id else ""))
    elif lc.get("installed") is False:
        checks.append("- ⚠️ **Install:** not reported as completed")
    if readiness.get("application_status"):
        icon = "✅" if readiness["application_status"] == "running" else "ℹ️"
        checks.append(f"- {icon} **Ready:** status {code_cell(readiness['application_status'], 40)}")
    if browser.get("status") == "verified":
        visible = browser.get("expected_content_visible")
        parts = []
        if visible is True:
            parts.append("content visible")
        elif visible is False:
            parts.append("content not confirmed")
        if browser.get("entry_port") is not None:
            parts.append(f"port {code_cell(browser['entry_port'], 16)}")
        if browser.get("service"):
            parts.append(f"service {code_cell(browser['service'], 80)}")
        icon = "⚠️" if visible is False else "✅"
        checks.append(f"- {icon} **Web UI:** {', '.join(parts) if parts else 'verified'}")
    elif browser.get("status") == "skipped":
        reason = browser.get("reason") or ""
        if reason == "x_casaos_ui_entry_not_declared":
            checks.append("- ⏭️ **Web UI:** skipped (no UI entry declared in Compose)")
        elif reason:
            checks.append(f"- ⏭️ **Web UI:** skipped ({code_cell(reason, 80)})")
        else:
            checks.append("- ⏭️ **Web UI:** skipped")
    transitions = [name for name, key in (("stop", "stopped"), ("start", "started"), ("restart", "restarted")) if lc.get(key) is True]
    if transitions or restart:
        meta = []
        containers = restart.get("containers")
        if containers is not None:
            meta.append(f"{containers} container" if containers == 1 else f"{containers} containers")
        advanced = restart.get("all_start_times_advanced")
        if advanced is True:
            meta.append("all start times advanced")
        elif advanced is False:
            meta.append("start times not all advanced")
        icon = "⚠️" if advanced is False else "✅"
        label = " → ".join(transitions) if transitions else "restart"
        checks.append(f"- {icon} **Stop/Start/Restart:** {label}" + (f" ({', '.join(meta)})" if meta else ""))
    uninstalled, removed = lc.get("uninstalled"), lc.get("containers_removed")
    if uninstalled is True and removed is True:
        checks.append("- ✅ **Uninstall:** application and containers removed")
    elif uninstalled is True:
        icon = "⚠️" if removed is False else "✅"
        detail = "application removed, containers still present" if removed is False else "application removed"
        checks.append(f"- {icon} **Uninstall:** {detail}")
    elif uninstalled is False:
        checks.append("- ⚠️ **Uninstall:** not reported as removed")
    if isinstance(cleanup, dict) and cleanup:
        app_rm, files_rm = cleanup.get("application_removed"), cleanup.get("private_files_removed")
        if app_rm is True and files_rm is True:
            checks.append("- ✅ **Guest cleanup:** application and private files removed")
        else:
            parts = [f"{k}={v}" for k, v in (("application_removed", app_rm), ("private_files_removed", files_rm)) if isinstance(v, bool)]
            if parts:
                checks.append(f"- ⚠️ **Guest cleanup:** {code_cell(', '.join(parts), 120)}")
    if not checks and not shot_url:
        return None
    alt = cell(f"{app_name} UI screenshot", 100).replace("[", "").replace("]", "") if shot_url else ""
    if collapsed:
        tags = ([dur] if dur else []) + (["UI screenshot"] if shot_url else [])
        suffix = f" ({', '.join(tags)})" if tags else ""
        block = ["<details>", f"<summary>{code_cell(app_path)} — ✅ PASS{suffix}</summary>"]
        if checks:
            block.extend(["", *checks])
        if shot_url:
            block.extend(["", f"![{alt}]({shot_url})"])
        block.append("</details>")
        return "\n".join(block)
    if not checks:
        return f"<details>\n<summary>{code_cell(app_path)} — ✅ PASS (UI screenshot)</summary>\n\n![{alt}]({shot_url})\n</details>"
    suffix = f" ({dur})" if dur else ""
    block = [f"#### {code_cell(app_path)} — ✅ PASS{suffix}", "", *checks]
    if shot_url:
        block.extend(["", "<details>", f"<summary>{code_cell(app_path)} — UI screenshot</summary>", "", f"![{alt}]({shot_url})", "</details>"])
    return "\n".join(block)


def render(apps, jobs, artifacts, run, validation=None, evidences=None, screenshots=None):
    validation = validation or {}
    evidences = evidences or {}
    screenshots = screenshots or {}
    validate_job = next((j for j in jobs if j.get("name") == "validate"), None)
    prepare_job = next((j for j in jobs if j.get("name") == "prepare"), None)
    validate_failed = validate_job is not None and validate_job.get("conclusion") in {"failure", "timed_out", "cancelled"}
    lifecycle_skipped = any(j.get("name", "").startswith("E2E ") and "matrix." in j["name"] and j.get("conclusion") == "skipped" for j in jobs)
    val_artifacts = [a for a in artifacts if a["name"] == f"app-e2e-validation-{run['run_attempt']}" and not a["expired"]]
    val_artifact_url = f"{run['html_url']}/artifacts/{val_artifacts[0]['id']}" if len(val_artifacts) == 1 else None
    val_job_url = validate_job.get("html_url") if validate_job else None

    table_rows = []
    raw_details = []
    pass_items = []
    counts = {"passed": 0, "failed": 0, "timed_out": 0, "cancelled": 0, "errored": 0, "skipped": 0, "deleted": 0}
    for app in apps:
        if app["status"] == "DELETED":
            counts["deleted"] += 1
            table_rows.append(f"| {code_cell(app['path'])} | DELETED | - | Not tested | - |")
            continue
        matches = [j for j in jobs if f"({app['key']}) / " in j["name"] or f"E2E {app['key']} / " in j["name"]]
        evidence_name = f"app-e2e-evidence-{run['run_attempt']}-{app['key']}"
        found = [a for a in artifacts if a["name"] == evidence_name and not a["expired"]]
        artifact_url = f"{run['html_url']}/artifacts/{found[0]['id']}" if len(found) == 1 else None

        if len(matches) == 1:
            job = matches[0]
            conclusion = job["conclusion"]
            job_url = job.get("html_url")
            ev = evidences.get(app["key"], {})
            dur = format_duration(ev.get("duration_s") if "duration_s" in ev else job_duration_s(job))
            status = {"success": "✅ PASS", "failure": "❌ FAIL", "cancelled": "⏹️ CANCELLED",
                      "skipped": "⏭️ BLOCKED / SKIPPED", "timed_out": "⏱️ TIMEOUT"}.get(conclusion, "⚠️ ERROR")
            if conclusion == "success" and artifact_url is None:
                status = "⚠️ ERROR (missing evidence)"
            links = ([f"[Log]({job_url})"] if job_url else []) + ([f"[Artifact]({artifact_url})"] if artifact_url else [])
            link_text = " · ".join(links) if links else "Unavailable"
            if conclusion == "success" and artifact_url is not None:
                counts["passed"] += 1
                pass_items.append({
                    "row_idx": len(table_rows),
                    "path": app["path"],
                    "app": app["app"],
                    "dur": dur,
                    "shot_url": screenshots.get(app["key"]),
                    "ev": ev,
                })
                table_rows.append(f"| {code_cell(app['path'])} | {status} | - | {summarize_pass(ev, dur)} | {link_text} |")
            else:
                if conclusion == "failure":
                    counts["failed"] += 1
                elif conclusion == "timed_out":
                    counts["timed_out"] += 1
                elif conclusion == "cancelled":
                    counts["cancelled"] += 1
                elif conclusion == "skipped":
                    counts["skipped"] += 1
                else:
                    counts["errored"] += 1
                phase = ev.get("phase") or "-"
                summary = summarize_failure(ev) if ev else (f"Job {conclusion}" if conclusion else "See job logs")
                table_rows.append(f"| {code_cell(app['path'])} | {status} | {code_cell(phase, 80) if phase != '-' else '-'} | {code_cell(summary, 180)} | {link_text} |")
                if conclusion in {"failure", "timed_out"} or (conclusion == "success" and artifact_url is None):
                    raw_details.append(("lifecycle", app["path"], app["app"], status, dur, job_url, artifact_url, screenshots.get(app["key"]), ev))
        elif len(matches) == 0 and (validate_failed or lifecycle_skipped):
            errs = validation.get(app["key"])
            links = ([f"[Validate Log]({val_job_url})"] if val_job_url else []) + ([f"[Validation]({val_artifact_url})"] if val_artifact_url else [])
            link_text = " · ".join(links) if links else "-"
            if errs:
                counts["failed"] += 1
                first = one_line(errs[0], 160)
                if len(errs) > 1:
                    first += f" (+{len(errs) - 1} more)"
                table_rows.append(f"| {code_cell(app['path'])} | ❌ VALIDATE FAILED | `validate` | {code_cell(first, 180)} | {link_text} |")
                raw_details.append(("validate", app["path"], errs, val_job_url, val_artifact_url))
            elif errs == []:
                counts["skipped"] += 1
                table_rows.append(f"| {code_cell(app['path'])} | ⏭️ BLOCKED / SKIPPED | `validate` | Skipped: another app failed validation | {link_text} |")
            elif validate_failed:
                counts["failed"] += 1
                table_rows.append(f"| {code_cell(app['path'])} | ❌ VALIDATE FAILED | `validate` | Validation failed without per-app report | {link_text} |")
            else:
                counts["skipped"] += 1
                prep_link = f"[Prepare Log]({prepare_job['html_url']})" if prepare_job and prepare_job.get("html_url") else link_text
                table_rows.append(f"| {code_cell(app['path'])} | ⏭️ BLOCKED / SKIPPED | - | Skipped before E2E | {prep_link} |")
        else:
            counts["errored"] += 1
            table_rows.append(f"| {code_cell(app['path'])} | ⚠️ ERROR (missing/ambiguous job) | - | Inspect workflow run | Unavailable |")

    if not apps:
        table_rows.append("| No changed application Compose | NOT REQUIRED | - | - | - |")

    tested_total = sum(counts[k] for k in ("passed", "failed", "timed_out", "cancelled", "errored", "skipped"))
    count_parts = []
    if tested_total and counts["passed"] == tested_total:
        count_parts.append(f"{counts['passed']}/{tested_total} passed")
    elif tested_total:
        for key, label in (("passed", "passed"), ("failed", "failed"), ("timed_out", "timed out"), ("cancelled", "cancelled")):
            if counts[key]:
                count_parts.append(f"{counts[key]} {label}")
        if counts["errored"]:
            count_parts.append(f"{counts['errored']} error" if counts["errored"] == 1 else f"{counts['errored']} errors")
        if counts["skipped"]:
            count_parts.append(f"{counts['skipped']} skipped")
    if counts["deleted"]:
        count_parts.append(f"{counts['deleted']} deleted")

    conclusion_badge = {"success": "✅ success", "failure": "❌ failure",
                        "cancelled": "⏹️ cancelled", "timed_out": "⏱️ timed_out"}.get(run["conclusion"], cell(run["conclusion"]))
    count_suffix = f" ({', '.join(count_parts)})" if count_parts else ""
    lines = [MARKER, "## Application Lifecycle E2E", "",
             f"Commit: `{run['tested_sha']}` · Run: [#{run['run_number']}]({run['html_url']})",
             f"Conclusion: **{conclusion_badge}{count_suffix}**"]
    if run["conclusion"] == "success" and tested_total and counts["passed"] == tested_total:
        ui_verified = sum(
            1 for item in pass_items
            if item["ev"].get("browser", {}).get("status") == "verified"
            and item["ev"].get("browser", {}).get("expected_content_visible") is not False
        )
        ui_skipped = sum(1 for item in pass_items if item["ev"].get("browser", {}).get("status") == "skipped")
        subject = "All lifecycle checks passed:" if tested_total == 1 else f"All {tested_total} apps passed"
        if ui_verified == tested_total:
            lines.append(f"{subject} Compose validation, install, readiness, web UI rendering, stop/start/restart, uninstall, and cleanup.")
        elif ui_skipped == tested_total:
            lines.append(f"{subject} Compose validation, install, readiness, stop/start/restart, uninstall, and cleanup (no web UI entry declared).")
        elif ui_verified and ui_skipped:
            lines.append(f"{subject} Compose validation, install, readiness, stop/start/restart, uninstall, and cleanup ({ui_verified} with web UI verified, {ui_skipped} headless).")
        else:
            lines.append(f"{subject} Compose validation, install, readiness, stop/start/restart, uninstall, and cleanup.")
    lines.extend(["",
                  f"Suite: `bbot-cli-install@2.2.3` / `{CASE_ID}` · ZimaOS `1.8.1`", "",
                  "| Application | Result | Phase | Summary | Links |",
                  "| --- | --- | --- | --- | --- |"])
    table_offset = len(lines)
    lines.extend(table_rows)

    footer = [f"<!-- source-run:{run['id']} attempt:{run['run_attempt']} -->"]
    if raw_details:
        lines.extend(["", "### Failure Details", ""])
        is_open = len(raw_details) <= 3
        omitted = 0
        for item in raw_details:
            if item[0] == "validate":
                _, app_path, errs, job_url, art_url = item
                tag = "<details open>" if is_open else "<details>"
                links = ([f"[View validate log]({job_url})"] if job_url else []) + ([f"[Download validation artifact]({art_url})"] if art_url else [])
                block_lines = [tag, f"<summary>{code_cell(app_path)} — ❌ VALIDATE FAILED</summary>", ""]
                if links:
                    block_lines.append("- **Links:** " + " · ".join(links))
                    block_lines.append("")
                block_lines.append(fenced("\n".join(errs)))
                block_lines.append("</details>")
                block = "\n".join(block_lines)
            else:
                _, app_path, app_name, status, dur, job_url, art_url, shot_url, ev = item
                block = format_detail_block(app_path, app_name, status, dur, job_url, art_url, shot_url, ev, is_open)
            projected = sum(len(line) + 1 for line in lines) + len(block) + sum(len(line) + 1 for line in footer) + 200
            if projected > MAX_COMMENT_CHARS:
                omitted += 1
                continue
            lines.extend([block, ""])
        if omitted:
            lines.append(f"_{omitted} additional failure detail block(s) omitted due to GitHub comment size limit; see job summaries and artifacts._")
            lines.append("")

    pass_blocks = []
    collapsed_pass = bool(raw_details)
    for item in pass_items:
        block = format_pass_block(item["path"], item["app"], item["dur"], item["shot_url"], item["ev"], collapsed_pass)
        if block:
            pass_blocks.append((table_offset + item["row_idx"], item["shot_url"], block))
    if pass_blocks:
        pass_header_added = False
        omitted_pass = 0
        for row_idx, shot_url, block in pass_blocks:
            header_lines = ["", "### Passed Verification", ""] if not pass_header_added else []
            shot_link = " · [Screenshot](#passed-verification)" if shot_url else ""
            projected = (
                sum(len(line) + 1 for line in lines)
                + sum(len(line) + 1 for line in header_lines)
                + len(block) + 2 + len(shot_link)
                + sum(len(line) + 1 for line in footer) + 200
            )
            if projected > MAX_COMMENT_CHARS:
                omitted_pass += 1
                continue
            lines.extend(header_lines)
            pass_header_added = True
            lines.extend([block, ""])
            if shot_link:
                lines[row_idx] = lines[row_idx][:-2] + shot_link + " |"
        if omitted_pass:
            notice = f"_{omitted_pass} additional passed verification block(s) omitted due to GitHub comment size limit; see job summaries and artifacts._"
            pad = 0 if pass_header_added else 1
            if sum(len(line) + 1 for line in lines) + pad + len(notice) + 2 + sum(len(line) + 1 for line in footer) <= MAX_COMMENT_CHARS:
                if not pass_header_added:
                    lines.append("")
                lines.extend([notice, ""])

    lines.extend(footer)
    return "\n".join(lines)


def report():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    run = api(f"/repos/{REPO}/actions/runs/{event['workflow_run']['id']}")
    if run["repository"]["full_name"] != REPO or run["path"] != ".github/workflows/app-pr-e2e.yml":
        raise ValueError("Unexpected source workflow")
    if run["event"] not in {"pull_request", "workflow_dispatch"}:
        raise ValueError("Unexpected source event")
    artifacts = api(f"/repos/{REPO}/actions/runs/{run['id']}/artifacts?per_page=100")["artifacts"]
    # At most 100 apps plus manifest/inputs/validation; fetch second page if full.
    if len(artifacts) == 100:
        artifacts += api(f"/repos/{REPO}/actions/runs/{run['id']}/artifacts?per_page=100&page=2")["artifacts"]
    inputs = [a for a in artifacts if a["name"] == f"app-e2e-manifest-{run['run_attempt']}"]
    manifest = manifest_from_artifact(inputs[0]) if len(inputs) == 1 else None
    prs = run["pull_requests"]
    if not prs and run["event"] == "pull_request":
        associated = pages(f"/repos/{REPO}/commits/{run['head_sha']}/pulls")
        prs = [p for p in associated if p["head"]["sha"] == run["head_sha"]]
    if manifest:
        number, sha = manifest["pr"], manifest["sha"]
        if not isinstance(number, int) or not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise ValueError("Invalid PR identity")
        if run["event"] == "pull_request" and not any(p["number"] == number and p["head"]["sha"] == sha for p in prs):
            raise ValueError("Manifest does not match source PR")
    elif len(prs) == 1:
        number, sha = prs[0]["number"], prs[0]["head"]["sha"]
    else:
        raise ValueError("No authenticated PR identity; inspect preparation logs")
    pr = api(f"/repos/{REPO}/pulls/{number}")
    if pr["state"] != "open" or pr["head"]["sha"] != sha:
        print("Ignoring results for a closed PR or outdated head")
        return
    files = pages(f"/repos/{REPO}/pulls/{number}/files")
    if len(files) != pr["changed_files"]:
        raise ValueError("Incomplete file list")
    apps = selected(files)
    run["tested_sha"] = sha
    # Jobs endpoints return an envelope, unlike issue/comment list endpoints.
    jobs = []
    for page in range(1, 101):
        batch = api(f"/repos/{REPO}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100&page={page}")["jobs"]
        jobs.extend(batch)
        if len(batch) < 100:
            break

    validation = {}
    validate_job = next((j for j in jobs if j.get("name") == "validate"), None)
    if validate_job and validate_job.get("conclusion") not in {"success", "skipped", None}:
        val_artifacts = [a for a in artifacts if a["name"] == f"app-e2e-validation-{run['run_attempt']}" and not a["expired"]]
        if len(val_artifacts) == 1:
            validation = validation_from_artifact(val_artifacts[0])

    # Prioritize failed/timed-out apps so passing evidence cannot starve failure diagnostics.
    failed_candidates, passed_candidates = [], []
    for app in apps:
        if app["status"] == "DELETED":
            continue
        matches = [j for j in jobs if f"({app['key']}) / " in j["name"] or f"E2E {app['key']} / " in j["name"]]
        if len(matches) != 1:
            continue
        conclusion = matches[0].get("conclusion")
        evidence_name = f"app-e2e-evidence-{run['run_attempt']}-{app['key']}"
        found = [a for a in artifacts if a["name"] == evidence_name and not a["expired"]]
        if len(found) != 1:
            continue
        if conclusion in {"failure", "timed_out"}:
            failed_candidates.append((app, found[0]))
        elif conclusion == "success":
            passed_candidates.append((app, found[0]))

    evidences = {}
    pending_pngs = {}
    fetched = 0
    for app, artifact in failed_candidates:
        if fetched >= MAX_EVIDENCE_FETCHES:
            break
        ev = evidence_from_artifact(artifact)
        png = ev.pop("screenshot_png", None)
        if png:
            pending_pngs[app["key"]] = png
        evidences[app["key"]] = ev
        fetched += 1
    for app, artifact in passed_candidates:
        if fetched >= MAX_EVIDENCE_FETCHES:
            break
        ev = pass_evidence_from_artifact(artifact)
        png = ev.pop("screenshot_png", None)
        if png and len(pending_pngs) < MAX_SCREENSHOT_UPLOADS:
            pending_pngs[app["key"]] = png
        if ev:
            evidences[app["key"]] = ev
        fetched += 1

    default_branch = (event.get("repository") or {}).get("default_branch") or ((pr.get("base") or {}).get("repo") or {}).get("default_branch")
    screenshots = publish_screenshots(number, run, pending_pngs, default_branch=default_branch)
    body = render(apps, jobs, artifacts, run, validation=validation, evidences=evidences, screenshots=screenshots)
    write_summary(body)
    comments = pages(f"/repos/{REPO}/issues/{number}/comments")
    existing = [c for c in comments if c["user"]["login"] == "github-actions[bot]" and c["body"].startswith(MARKER)]
    # Recheck after all network reads, immediately before the write.
    current = api(f"/repos/{REPO}/pulls/{number}")
    if current["state"] != "open" or current["head"]["sha"] != sha:
        return
    if existing:
        comment = existing[-1]
        prior = re.search(r"source-run:(\d+) attempt:(\d+)", comment["body"])
        if prior and (int(prior[1]), int(prior[2])) > (run["id"], run["run_attempt"]):
            print("Ignoring older run")
            return
        api(f"/repos/{REPO}/issues/comments/{comment['id']}", {"body": body}, "PATCH")
    else:
        api(f"/repos/{REPO}/issues/{number}/comments", {"body": body}, "POST")


if __name__ == "__main__":
    {"prepare": prepare, "validate": validate, "report": report}[sys.argv[1]]()
