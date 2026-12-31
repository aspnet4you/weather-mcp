# Create virtual environment
python -m venv .venv

# Activate virtual environment
.venv\Scripts\Activate.ps1

# Install MCP SDK (with CLI tools), httpx for API calls, and debugpy for VS Code debugging
python -m pip install -r requirements.txt