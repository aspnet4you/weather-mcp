# Weather MCP Server (`weather-mcp`)

A serverless Python **Model Context Protocol (MCP)** server built with **MCP SDK** and **Mangum** for **AWS Lambda** and **Amazon Bedrock AgentCore Gateway**. It provides real-time weather and 7-day forecast tools powered by the **Open-Meteo API**, protected by **Microsoft Entra ID** JWT validation and fine-grained OAuth scope authorization.

---

## Features & Tools

| Tool Name | Required Scope (`scp`) | Description |
| :--- | :--- | :--- |
| `get_city_weather` | `WeatherMCP.get_city_weather` | Returns current temperature, wind speed, and weather conditions for a given city. |
| `get_7_day_forecast` | `WeatherMCP.get_7_day_forecast` | Returns a 7-day daily forecast (high/low temperatures, precipitation probability, and max wind speed) using `timezone="auto"`. |

---

## Architecture Overview

1. **AgentCore Gateway Integration:** Exposed as an aggregated `mcpServer` target behind Amazon Bedrock AgentCore Gateway using `AWS_IAM` outbound authentication to the AWS Lambda Function URL.
2. **User Context Propagation:** A Gateway Request Interceptor Lambda forwards the user's exchanged Entra ID access token via the `X-User-Authorization` header.
3. **Zero-Extra-Dependency JWT & Scope Enforcement (`entra_auth.py`):** Validates the token's cryptographic signature (via Microsoft Entra ID JWKS), issuer (`iss`), expiration (`exp`), audience (`aud`), and required tool scopes (`scp`) using Python `ContextVar` and the `@require_entra_auth` decorator.
4. **Serverless ASGI Execution:** Uses `Mangum(..., lifespan="on")` inside `lambda_handler` to serve MCP Streamable HTTP (`/mcp`) on AWS Lambda (Python 3.13).

---

## Prerequisites

* **Python 3.13+**
* **Microsoft Entra ID App Registration** exposing the following API scopes:
  * `api://<ENTRA_AUDIENCE>/WeatherMCP.get_city_weather`
  * `api://<ENTRA_AUDIENCE>/WeatherMCP.get_7_day_forecast`
* **AWS Lambda** (Python 3.13 runtime) with a Function URL enabled (`AWS_IAM` auth) and `streamable_http` transport support.

---

## Environment Variables

Configure these environment variables in your AWS Lambda function (or local environment):

| Variable | Description | Example |
| :--- | :--- | :--- |
| `ENTRA_TENANT_ID` | Microsoft Entra ID Tenant GUID | `00000000-0000-0000-0000-000000000000` |
| `ENTRA_AUDIENCE` | Application (Client) ID URI / Audience expected in JWT `aud` | `11111111-1111-1111-1111-111111111111` |
| `ALLOWED_HOSTS` | Comma-separated allowed host headers for DNS rebinding protection | `your-url-id.lambda-url.us-east-1.on.aws,localhost,127.0.0.1` |

---

## Local Setup & Installation

1. **Activate the virtual environment:**
   Run the included PowerShell helper script to create/activate `.venv`:
   ```powershell
   .\active_venv.ps1
   ```

2. **Install dependencies:**
   ```powershell
   python -m pip install -r requirements.txt
   ```

---

## Local Testing & Debugging in VS Code

Because `.vscode/` is excluded from source control, create `.vscode/mcp.json` and `.vscode/launch.json` locally if you want to test with GitHub Copilot Agent or attach the VS Code debugger.

### 1. Local MCP Configuration (`.vscode/mcp.json`)

Create `.vscode/mcp.json` to run the MCP server locally via `stdio` (or point to a local HTTP endpoint) in VS Code / GitHub Copilot Agent:

```json
{
  "servers": {
    "weather-mcp-local": {
      "type": "stdio",
      "command": "\${workspaceFolder}/.venv/Scripts/python.exe",
      "args": ["weather.py"],
      "env": {
        "ENTRA_TENANT_ID": "YOUR_ENTRA_TENANT_ID",
        "ENTRA_AUDIENCE": "YOUR_ENTRA_AUDIENCE",
        "ALLOWED_HOSTS": "localhost,127.0.0.1"
      }
    }
  }
}
```

> **Note:** Adjust `weather.py` to match your entry-point filename if different. If testing JWT validation locally over HTTP, configure `"type": "http"` with `"url": "http://127.0.0"` and pass your `Authorization: Bearer <TOKEN>` header.

### 2. Debugging with `debugpy` (`.vscode/launch.json`)

Create `.vscode/launch.json` to attach VS Code to a running `debugpy` listener on port `5678`:

```json
{
  "version": "0.2.0",
  "configurations": [
    {
      "name": "Debug MCP Weather Server",
      "type": "debugpy",
      "request": "attach",
      "connect": {
        "host": "127.0.0.1",
        "port": 5678
      }
    }
  ]
}
```

To start the server with `debugpy` listening for the VS Code attach session:

```powershell
python -m debugpy --listen 127.0.0.1:5678 weather.py
```

---

## AWS Lambda Deployment Notes

1. Package your Python files (`weather.py`, `entra_auth.py`) along with the Linux-compatible dependencies (`mcp`, `httpx`, `mangum`, `pydantic`) into a deployment `.zip` (e.g., via AWS CloudShell on Python 3.13).
2. Set the Lambda handler to `weather.lambda_handler`.
3. If adding or updating tools, remember to trigger a **Target Sync** in **Amazon Bedrock AgentCore Gateway** so the gateway refreshes its tool discovery cache (`tools/list`).
