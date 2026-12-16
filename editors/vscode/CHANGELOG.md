# Changelog

## 0.1.0

First version.

- Problems from `python -m tetrascribe.ci` (SARIF) on open and on save, with rule ids, severities and links to the rule
  documentation; allowed warnings shown as hints with their reason.
- Status bar item with the verdict of the active file.
- Read-back hover on the policy name and on each hook entry.
- Commands: Verify policy, Show read-back (`tetrascribe.explain`), Diff with git HEAD (`tetrascribe.policy_diff`), Open
  in TetraScribe Studio, Copy TetraScribe Studio link.
- JSON Schema from the pinned Tetragon v1.8.0 CRDs for the Red Hat YAML extension, by file name and by content.
- 80 snippets: a whole policy and a `kprobes` entry for each of the 7 hooks in the catalog, and the 66 cookbook recipe
  variants.
- Restricted Mode: no Python is run in an untrusted workspace.
