# ScamSathi AI

ScamSathi AI is a web application that helps users assess suspicious messages and URLs using rule-based risk analysis.

## Features

- Suspicious message analysis
- URL pattern checking
- Risk scores and warning indicators
- Scan history
- Dashboard statistics
- SQLite database
- Responsive web interface

## Technologies

- Python
- Flask
- HTML
- CSS
- JavaScript
- SQLite

## Installation

1. Install Python 3.
2. Open PowerShell in the project folder.
3. Create a virtual environment:

   ```powershell
   python -m venv .venv
   ```

4. Activate the environment:

   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```

5. Install dependencies:

   ```powershell
   pip install -r requirements.txt
   ```

6. Start the application:

   ```powershell
   python app.py
   ```

7. Open http://127.0.0.1:5000 in your browser.

## Limitations

The current version uses rule-based analysis, not a trained machine-learning model. Risk scores are estimates, not guarantees. A low-risk result does not prove that a message or URL is safe. URLs are analyzed without visiting them.
