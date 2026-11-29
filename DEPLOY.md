# Deploy Solstice (Render free plan)
1. Put these files in a PUBLIC GitHub repo (the hackathon needs this anyway). Never commit your key.
2. Render > New > Web Service > pick the repo.
   Runtime Python 3 | Build: pip install -r requirements.txt | Start: python server.py | Instance: Free
3. Environment > add GEMINI_API_KEY (your key). Optional: PYTHON_VERSION=3.12.7
4. Deploy. Open https://YOUR-SERVICE.onrender.com/api/selftest : it must say "ok": true
5. Open the main address. The chat header should say Live Gemini.
Free plan sleeps after 15 idle minutes and takes about a minute to wake: open it once before sharing.
