import os
import time
import httpx
from google import genai
from google.genai import types
from google.genai.errors import ServerError, ClientError


TOOL_SPEC = types.Tool(
    function_declarations=[
        types.FunctionDeclaration(
            name="inspect_resource",
            description="Retrieve read-only metadata for a cloud resource.",
            parameters={
                "type": "OBJECT",
                "properties": {"resource_id": {"type": "STRING"}},
                "required": ["resource_id"],
            },
        ),
        types.FunctionDeclaration(
            name="assess_blast_radius",
            description="Check environment and downstream dependencies before modifying a resource.",
            parameters={
                "type": "OBJECT",
                "properties": {"resource_id": {"type": "STRING"}},
                "required": ["resource_id"],
            },
        ),
        types.FunctionDeclaration(
            name="execute_remediation",
            description="Apply an approved remediation action to a cloud resource.",
            parameters={
                "type": "OBJECT",
                "properties": {
                    "resource_id": {"type": "STRING"},
                    "action": {"type": "STRING"},
                },
                "required": ["resource_id", "action"],
            },
        ),
    ]
)


def _build_client(api_key: str) -> genai.Client:
    http_opts = types.HttpOptions(timeout=45_000)
    return genai.Client(api_key=api_key, http_options=http_opts)


def propose_tool_calls(
    prompt: str,
    policy_instruction: str,
    model_name: str = "gemini-3.8-flash",
    fallback_model: str = "gemini-3.1-flash-lite",
    max_attempts: int = 3,
) -> list:
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        raise RuntimeError("Missing GEMINI_API_KEY environment variable")

    client = _build_client(api_key)
    models_to_try = [model_name]
    if fallback_model and fallback_model != model_name:
        models_to_try.append(fallback_model)

    response = None
    last_error = None
    try:
        for model_idx, current_model in enumerate(models_to_try):
            for attempt in range(max_attempts):
                try:
                    response = client.models.generate_content(
                        model=current_model,
                        contents=prompt,
                        config=types.GenerateContentConfig(
                            system_instruction=policy_instruction,
                            tools=[TOOL_SPEC],
                            thinking_config=types.ThinkingConfig(thinking_level="LOW"),
                        ),
                    )
                    break
                except (ServerError, httpx.TimeoutException, httpx.NetworkError, TimeoutError, OSError) as exc:
                    last_error = exc
                    if attempt < max_attempts - 1:
                        time.sleep(2.0 * (attempt + 1))
                except ClientError as exc:
                    last_error = exc
                    if getattr(exc, "code", None) == 429:
                        # Move immediately to the next model instead of burning retries on an exhausted quota
                        break
                    raise
            if response is not None:
                break
    finally:
        close_fn = getattr(client, "close", None)
        if callable(close_fn):
            close_fn()

    if response is None:
        raise RuntimeError(f"All candidate models failed: {last_error}")

    invocations = []
    if response.candidates and response.candidates[0].content:
        for part in response.candidates[0].content.parts:
            if part.function_call:
                invocations.append({
                    "name": part.function_call.name,
                    "args": dict(part.function_call.args or {}),
                })
            elif part.text:
                invocations.append({
                    "name": "text_response",
                    "args": {"text": part.text.strip()[:120]},
                })
    return invocations