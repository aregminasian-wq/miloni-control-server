# Control server

Requires Node.js 20+. Run `node server.mjs` in this folder. The first registered account becomes the bootstrap administrator.

For a free public deployment, import this folder into a Git repository and create a Render Blueprint from `render.yaml`. The Blueprint provisions both the service and a PostgreSQL database for accounts, bans, and sessions. Render assigns an HTTPS URL; copy that URL into `control_server_config.h`, rebuild the loader, and never expose `data/store.json` in the repository. Render's free Postgres is a development database and expires after 30 days.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/aregminasian-wq/miloni-control-server)
