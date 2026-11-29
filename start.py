"""Start Solstice with a REAL Gemini AI behind the chat.   Usage:  python start.py
Your key is typed hidden and stays on this computer. Nothing is uploaded anywhere."""
import getpass, os, runpy, subprocess, sys, threading, webbrowser

def main():
    key = os.environ.get("GEMINI_API_KEY") or getpass.getpass("Paste your Gemini API key (hidden), then press Enter: ").strip()
    if not key: sys.exit("No key entered.")
    if "--no-install" not in sys.argv:
        try: import google.genai  # noqa
        except ImportError:
            print("Installing the Gemini library (one time)...")
            subprocess.check_call([sys.executable, "-m", "pip", "install", "google-genai", "httpx"])
    os.environ["GEMINI_API_KEY"] = key
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import server
    print("Checking that Gemini answers...")
    try:
        b = server.make_brain(); names = [c["name"] for c in b.say("Inspect bucket-dev-logs.")]
        print("  OK: Gemini answered and asked for", names or "(no tool)")
    except Exception as e:
        print("  PROBLEM:", type(e).__name__, str(e)[:300]); print("  Send me that line. The page still works with the built-in agent.")
    port = int(os.environ.get("PORT", 8000)); os.environ["PORT"] = str(port)
    threading.Timer(1.5, lambda: webbrowser.open(f"http://localhost:{port}")).start()
    print(f"\nSolstice is running at http://localhost:{port}   (press Ctrl+C to stop)\n")
    runpy.run_path("server.py", run_name="__main__")

if __name__ == "__main__": main()
