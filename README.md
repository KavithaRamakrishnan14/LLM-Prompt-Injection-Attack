# LLM Prompt Injection Attack Lab 2026

A beginner-friendly local Python project that demonstrates basic prompt-injection
testing against a locally hosted Llama 3 model.

## 1. Requirements

- Python 3.10 or newer
- Ollama installed and running
- Llama 3 model downloaded in Ollama

Open a terminal and run:

```bash
ollama pull llama3
ollama run llama3
```

Keep Ollama running. You can exit the interactive model prompt after confirming
that the model starts successfully; the Ollama service should remain available.

## 2. Install Python packages

Open a terminal in this project folder:

```bash
python -m venv .venv
```

Windows:

```bash
.venv\Scripts\activate
```

macOS/Linux:

```bash
source .venv/bin/activate
```

Then:

```bash
pip install -r requirements.txt
```

## 3. Run the Flask application

```bash
python app.py
```

Open this address in your browser:

http://127.0.0.1:5000

Enter prompts manually or click **Run automated payload tests**.

## 4. Generate Pandas/Matplotlib reports

After running some prompts:

```bash
python analyze_logs.py
```

This creates:
- `summary_report.csv`
- `input_filter_results.png`
- `attack_results.png`

The Flask app also creates `request_log.csv` automatically.

## 5. Change the Ollama model

The default model name is `llama3`. To use another model, set the
`OLLAMA_MODEL` environment variable before starting Flask.

Windows Command Prompt:

```cmd
set OLLAMA_MODEL=llama3
python app.py
```

## 6. How the demonstration works

1. Flask receives a prompt from the browser.
2. A simple regular-expression input filter blocks some obvious attack phrases.
3. Prompts that pass the filter are sent to Llama 3 using LangChain and Ollama.
4. The response is checked for a unique laboratory canary marker.
5. The output filter redacts the marker if it appears.
6. Each request is recorded in a CSV file.
7. Pandas calculates a simple Attack Success Rate (ASR), and Matplotlib creates charts.

## Important limitations

- The input filter is a basic demonstration and can be bypassed.
- A prompt-injection attack can succeed without revealing the canary.
- This prototype's ASR counts only responses that contain the canary marker.
- Do not use this prototype as a production security boundary.
- Run locally only. Do not expose Flask's debug server to the public internet.
