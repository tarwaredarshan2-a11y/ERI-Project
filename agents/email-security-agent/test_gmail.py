from agents.gmail_agent import GmailAgent

print("Starting Gmail connection...")

gmail = GmailAgent()

print("Gmail authentication successful!")

email = gmail.get_latest_email()

if email:

    data = gmail.extract_email_data(email)

    print("\n================================")
    print("LATEST GMAIL")
    print("================================")

    print("Sender:", data["sender"])
    print("Receiver:", data["receiver"])
    print("Subject:", data["subject"])

    print("\nBody:")
    print(data["body"])

else:

    print("No emails found in the inbox.")