import json
import logging
import os
import httpx
from mangum import Mangum
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from entra_auth import (
    EntraJWTValidator,
    authenticate_mcp_lambda_event,
    current_user_claims,
    require_entra_auth,
)

# Load configuration from environment variables with fallback defaults for local stdio testing
ENTRA_TENANT_ID = os.environ.get("ENTRA_TENANT_ID", "c33386cf-6e11-484c-a983-b49975ce571a")
ENTRA_AUDIENCE = os.environ.get("ENTRA_AUDIENCE", "11b45296-687e-4b7d-8400-a69a2225fe36")
ALLOWED_HOSTS = [
    host.strip()
    for host in os.environ.get(
        "ALLOWED_HOSTS",
        "kry7nlkvztqz37qnp4yhulxgue0vfddf.lambda-url.us-east-1.on.aws",
    ).split(",")
    if host.strip()
]

# Open-Meteo explicit subdomain endpoints
GEOCODING_API_URL = os.environ.get("GEOCODING_API_URL", "https://geocoding-api.open-meteo.com/v1/search")
FORECAST_API_URL = os.environ.get("FORECAST_API_URL", "https://api.open-meteo.com/v1/forecast")

# Initialize reusable Entra ID validator
jwt_validator = EntraJWTValidator(
    tenant_id=ENTRA_TENANT_ID,
    expected_audience=ENTRA_AUDIENCE,
)

# Configure Lambda logger
logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Initialize the v2 MCPServer at module scope (runs once per cold start)
mcp = MCPServer("weather-server")

REQUEST_TIMEOUT = httpx.Timeout(10.0, connect=5.0)


async def _geocode_city(client: httpx.AsyncClient, city_clean: str) -> tuple[dict | None, str | None]:
    """Resolve a city name to coordinates and a formatted display name."""
    geo_res = await client.get(
        GEOCODING_API_URL,
        params={"name": city_clean, "count": 1, "language": "en", "format": "json"},
    )
    geo_res.raise_for_status()
    geo_data = geo_res.json()

    if not geo_data.get("results"):
        return None, f"Could not find coordinates for city: '{city_clean}'."

    location = geo_data["results"][0]
    resolved_parts = [
        location.get("name", ""),
        location.get("admin1", ""),
        location.get("country", ""),
    ]
    resolved_name = ", ".join(part for part in resolved_parts if part)

    return {
        "latitude": location["latitude"],
        "longitude": location["longitude"],
        "resolved_name": resolved_name,
    }, None


@mcp.tool()
@require_entra_auth(scopes=["WeatherMCP.get_city_weather"])
async def get_city_weather(city: str) -> str:
    """Get the current weather for a given city using Open-Meteo.

    Args:
        city: The name of the city (e.g., "Dallas", "Austin", "Chicago")
    """
    logger.info(f"get_city_weather tool invoked for city='{city}'")

    city_clean = city.strip()
    if not city_clean:
        return "Please provide a valid city name."

    try:
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
            location, err = await _geocode_city(client, city_clean)
            if err:
                return err

            weather_res = await client.get(
                FORECAST_API_URL,
                params={
                    "latitude": location["latitude"],
                    "longitude": location["longitude"],
                    "current": "temperature_2m,wind_speed_10m,relative_humidity_2m",
                    "temperature_unit": "fahrenheit",
                    "wind_speed_unit": "mph",
                },
            )
            weather_res.raise_for_status()
            weather_data = weather_res.json()

    except httpx.TimeoutException:
        return f"Request timed out while fetching weather data for '{city_clean}'. Please try again."
    except httpx.HTTPStatusError as exc:
        return f"Open-Meteo API returned an HTTP {exc.response.status_code} error for '{city_clean}'."
    except httpx.RequestError as exc:
        return f"Network error while contacting Open-Meteo: {exc}"
    except ValueError:
        return "Received an invalid JSON response from Open-Meteo."

    current = weather_data.get("current", {})
    units = weather_data.get("current_units", {})

    if not current:
        return f"Weather data was unavailable for {location['resolved_name']}."

    temp = current.get("temperature_2m", "N/A")
    temp_unit = units.get("temperature_2m", "°F")
    wind = current.get("wind_speed_10m", "N/A")
    wind_unit = units.get("wind_speed_unit", "mph")
    humidity = current.get("relative_humidity_2m", "N/A")

    return (
        f"Current weather in {location['resolved_name']}:\n"
        f"- Temperature: {temp}{temp_unit}\n"
        f"- Wind Speed: {wind} {wind_unit}\n"
        f"- Humidity: {humidity}%"
    )


@mcp.tool()
@require_entra_auth(scopes=["WeatherMCP.get_7_day_forecast"])
async def get_7_day_forecast(city: str) -> str:
    """Get the 7-day daily weather forecast for a given city using Open-Meteo.

    Args:
        city: The name of the city (e.g., "Dallas", "Austin", "Chicago")
    """
    logger.info(f"get_7_day_forecast tool invoked for city='{city}'")

    city_clean = city.strip()
    if not city_clean:
        return "Please provide a valid city name."

    try:
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT) as client:
            location, err = await _geocode_city(client, city_clean)
            if err:
                return err

            weather_res = await client.get(
                FORECAST_API_URL,
                params={
                    "latitude": location["latitude"],
                    "longitude": location["longitude"],
                    "daily": "temperature_2m_max,temperature_2m_min,precipitation_probability_max,wind_speed_10m_max",
                    "temperature_unit": "fahrenheit",
                    "wind_speed_unit": "mph",
                    "timezone": "auto",
                    "forecast_days": 7,
                },
            )
            weather_res.raise_for_status()
            forecast_data = weather_res.json()

    except httpx.TimeoutException:
        return f"Request timed out while fetching 7-day forecast for '{city_clean}'. Please try again."
    except httpx.HTTPStatusError as exc:
        return f"Open-Meteo API returned an HTTP {exc.response.status_code} error for '{city_clean}'."
    except httpx.RequestError as exc:
        return f"Network error while contacting Open-Meteo: {exc}"
    except ValueError:
        return "Received an invalid JSON response from Open-Meteo."

    daily = forecast_data.get("daily", {})
    units = forecast_data.get("daily_units", {})
    dates = daily.get("time", [])

    if not dates:
        return f"7-day forecast data was unavailable for {location['resolved_name']}."

    temp_unit = units.get("temperature_2m_max", "°F")
    wind_unit = units.get("wind_speed_unit", "mph")
    highs = daily.get("temperature_2m_max", [])
    lows = daily.get("temperature_2m_min", [])
    precip_probs = daily.get("precipitation_probability_max", [])
    max_winds = daily.get("wind_speed_10m_max", [])

    lines = [f"7-day forecast for {location['resolved_name']}:"]
    for i, day in enumerate(dates):
        high = highs[i] if i < len(highs) else "N/A"
        low = lows[i] if i < len(lows) else "N/A"
        precip = precip_probs[i] if i < len(precip_probs) else "N/A"
        wind = max_winds[i] if i < len(max_winds) else "N/A"
        lines.append(
            f"- {day}: High {high}{temp_unit}, Low {low}{temp_unit}, "
            f"Precip {precip}%, Max Wind {wind} {wind_unit}"
        )

    return "\n".join(lines)


def lambda_handler(event, context):
    """AWS Lambda entry point wrapping Streamable HTTP via Mangum."""

    headers = event.get("headers") or {}
    raw_body = event.get("body") or "{}"
    try:
        body_json = json.loads(raw_body) if isinstance(raw_body, str) else raw_body
    except Exception:
        body_json = {}

    logger.info(json.dumps({
        "msg": "Incoming request to weather-mcp-server",
        "path": event.get("rawPath"),
        "mcp_method": body_json.get("method") if isinstance(body_json, dict) else None,
        "has_x_user_auth": "x-user-authorization" in {k.lower() for k in headers},
        "header_keys": list(headers.keys()),
    }))

    claims, auth_error = authenticate_mcp_lambda_event(event, jwt_validator)
    if auth_error:
        return auth_error

    token_ctx = current_user_claims.set(claims)

    try:
        app = mcp.streamable_http_app(
            json_response=True,
            stateless_http=True,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=bool(ALLOWED_HOSTS),
                allowed_hosts=ALLOWED_HOSTS,
            ),
        )

        asgi_handler = Mangum(app, lifespan="on")

        response = asgi_handler(event, context)

        logger.info(f"Outgoing HTTP status: {response.get('statusCode')}")
        return response
    finally:
        current_user_claims.reset(token_ctx)


if __name__ == "__main__":
    mcp.run(transport="stdio")