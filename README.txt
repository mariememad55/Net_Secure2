NEXUS - Integrated Network Security System

Modules:
1. Network Scanning using Nmap
2. Security Analysis with clear risk distribution and recommendations
3. AES and DES encryption/decryption
4. PDF security report generation

Run on Windows:
1. Extract this folder.
2. Open the folder in VS Code.
3. Install requirements:
   python -m pip install -r requirements.txt
4. Make sure Nmap is installed and its folder is in PATH.
   If Nmap is in D:\Network Scanner, for the current PowerShell session run:
   $env:Path += ";D:\Network Scanner"
5. Start the app:
   streamlit run app.py

Open the local URL printed in the terminal (usually http://localhost:8501).

Important:
- Only scan devices/networks you own or have explicit permission to test.
- DES is included for educational comparison only and is not secure for real-world use.
- "Unknown" means the project has no configured rule for that port; it does not mean the port is safe.
