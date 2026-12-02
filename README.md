## Hubrise - Apprise Notifications for GitHub Releases

<img align="left" width="100" height="100" src="https://raw.githubusercontent.com/driftywinds/hubrise/716360dd94e32c63f207d1d50d270a1244c6354b/assets/icon.svg"> Stay up to date with your favourite GitHub Repositories.

<br>

[![Pulls](https://img.shields.io/docker/pulls/driftywinds/hubrise.svg?style=for-the-badge)](https://img.shields.io/docker/pulls/driftywinds/hubrise.svg?style=for-the-badge)

Also available on Docker Hub - [```driftywinds/hubrise:latest```](https://hub.docker.com/repository/docker/driftywinds/hubrise/general)

### How to use: - 

1. Download the ```compose.yml``` and optionally the ```.env``` file from the repo [here](https://github.com/driftywinds/hubrise). The `.env` file is only useful if you want to let the users of your instance get their Telegram notifications from a bot you have created so they don't have to create a bot for themselves.
2. Configure the `.env` file with your own Telegram bot token.
3. Run ```docker compose up -d```.
4. Setup the first user (which has admin privileges by default) here `https://localhost:3035` and get started.

<br>

You can check logs live with this command: - 
```
docker compose logs -f
```
### For dev testing: -
- have python3 installed on your machine
- clone the repo
- go into the directory and run these commands: -
```
python3 -m venv .venv
source .venv/bin/activate
pip install --no-cache-dir -r requirements.txt
```  
- then run ```python3 app.py```


### Working on the UI: -
The interface is a [Svelte 5](https://svelte.dev) app in `frontend/` (built with Vite). The Flask API is unchanged; the Docker image builds the UI in a first stage and serves the result.
```
# terminal 1 - API
python3 app.py

# terminal 2 - UI with hot reload on http://localhost:5173 (proxies /api to :5000)
cd frontend
npm install
npm run dev
```
To let Flask serve your local build instead, run `npm run build` in `frontend/` and restart `app.py`. If no build exists, Flask falls back to the old `templates/index.html`.
