# D5 isolated acceptance source

This repository contains synthetic GitHub Downloader test data only. It does not distribute software. Each mock Editor release contains only ZIP archives of plain text. The temporary Linux test runner is built from the pinned v0.4.3 source with only the catalog repository constant changed. No production secrets are part of the source or artifacts.

Only manual, explicitly enabled fixture checks may advance the simulated clock. Scheduled checks always use real time. The test source has its own repository ID, catalog UUID, workflow history and two-draft limit. Maintainer decisions are required for both drafts.
