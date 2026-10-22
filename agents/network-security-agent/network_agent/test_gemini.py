from llm_client import MODEL, client

print("Gemini model:", MODEL)

response = client.models.generate_content(
    model=MODEL,
    contents="Reply with exactly: GEMINI CONNECTION OK",
)

print(response.text.strip())
