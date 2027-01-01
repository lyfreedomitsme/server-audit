# Contributing to Server Audit

The maintained branch is `main`. Issues and pull requests in English or Russian are welcome.

## Report a diagnostic problem

Include the script version or commit, Linux distribution, Bash version, affected report section, and the expected and actual findings. Describe whether the command ran in a container and whether it had root privileges. Replace real domains and paths with examples.

Do not attach a full report. Even after automatic redaction, logs and filesystem metadata can identify users or infrastructure. For a suspected secret leak, reproduce it with a fake value and share only the synthetic example. Never post credentials or live server details.

## Test a change

Run these checks from the repository root without root privileges. They check shell syntax and exercise the redaction function on synthetic data.

```bash
bash -n server_audit.sh
python3 tests/redaction.py
```

For a new redaction rule, add a fake secret to the fixtures and a diagnostic line that should survive filtering. For a new diagnostic, cover both the detected condition and a missing optional tool. Keep checks diagnostic and avoid automatic configuration changes.

Review integration tests before running them. Use a disposable VM for tests requiring root or changing system state. In the pull request, list the checks you ran, any skipped tests, and an anonymized example of the report change.
