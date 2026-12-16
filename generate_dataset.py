"""Build a synthetic, labelled email corpus (legitimate / suspicious / phishing).

The generator mixes theme-specific sentences with shared filler sentences and ~3% label noise, so the
classes overlap the way real mail does. It exists so the project runs offline. For a real deployment,
train on a public corpus instead:  python -m ml.train --data your_emails.csv  (columns: subject, body, label)
"""
import argparse
import csv
import random
from pathlib import Path

import config

NAMES = ["Priya", "Arjun", "Meera", "Karthik", "Sara", "John", "Anita", "Rahul", "Divya", "Michael", "Farah", "Lee"]
BRANDS = ["PayPal", "Microsoft", "Amazon", "Apple", "Netflix", "HDFC Bank", "SBI", "ICICI Bank", "Paytm",
          "Flipkart", "DHL", "FedEx", "Google", "LinkedIn"]

THEMES = {
    "phishing": [
        {"subjects": ["Urgent: your {brand} account has been suspended", "Security alert: unusual sign-in to your {brand} account",
                      "Action required: verify your {brand} account", "Your {brand} account will be closed"],
         "sentences": ["We detected unusual activity on your {brand} account and have temporarily limited access.",
                       "To restore your account you must verify your identity immediately.",
                       "If you do not confirm your details within 24 hours your account will be permanently suspended.",
                       "Click the link below to log in and confirm your password and card details.",
                       "Your account has been locked for your protection, sign in now to unlock it.",
                       "For your security please re-enter your username, password and one time password.",
                       "This is your final notice, failure to respond will result in account termination.",
                       "Please update your billing information to avoid interruption of service."]},
        {"subjects": ["Payment failed for your {brand} subscription", "Invoice {order} attached",
                      "Unauthorized transaction of {amount} detected", "Refund of {amount} pending"],
         "sentences": ["A payment of {amount} was declined and your subscription will be cancelled.",
                       "We could not process your payment, update your card number and CVV to continue.",
                       "An unauthorized transaction of {amount} was made from your account, dispute it now by logging in.",
                       "You are eligible for a refund of {amount}, submit your bank details to receive the funds.",
                       "Please open the attached invoice and sign in with your email password to view it.",
                       "Confirm your bank account number and PIN to release the pending transfer."]},
        {"subjects": ["Congratulations, you have won {amount}!", "You are our lucky winner", "Claim your {brand} gift card now",
                      "Final reminder: unclaimed reward"],
         "sentences": ["You have been selected to receive a {amount} gift card from {brand}.",
                       "To claim your prize confirm your personal details and pay a small processing fee.",
                       "This offer expires today, claim your reward immediately.",
                       "Reply with your full name, address and date of birth to receive your winnings.",
                       "Click here to claim before someone else does."]},
        {"subjects": ["Your {brand} package could not be delivered", "Delivery failed: action required", "Pay customs fee for parcel {order}"],
         "sentences": ["We attempted to deliver your parcel but the address was incomplete.",
                       "Pay the redelivery fee of {amount} to schedule a new delivery, otherwise your package will be returned.",
                       "Confirm your address and card details using the link below.",
                       "Your parcel is held at our depot, pay the customs fee now to release it."]},
        {"subjects": ["Your mailbox is almost full", "Password expires today", "Action required: re-validate your email", "Webmail upgrade notice"],
         "sentences": ["Your mailbox storage is 99 percent full and you will stop receiving messages.",
                       "Your password expires today, click here to keep the same password.",
                       "The IT help desk is upgrading webmail, you must validate your email account to avoid deactivation.",
                       "Sign in with your email username and password to complete the upgrade.",
                       "Failure to verify will lead to loss of access to your account."]},
        {"subjects": ["Salary payment on hold", "Income tax refund notification", "Updated payroll details required"],
         "sentences": ["Your salary payment is on hold due to a bank detail mismatch.",
                       "Confirm your bank details through the secure portal to receive your pay today.",
                       "The tax department has calculated a refund of {amount} for you.",
                       "To receive your refund submit your PAN, Aadhaar number and bank account details.",
                       "Complete the form immediately to avoid delay."]},
    ],
    "suspicious": [
        {"subjects": ["Exclusive offer just for you", "Limited time deal: save 70%", "Don't miss out on this amazing offer", "Hot deals inside"],
         "sentences": ["Buy now and save up to 70 percent on luxury watches and designer bags.",
                       "This limited time offer will not last, order today.",
                       "Get the best prices on supplements delivered to your door.",
                       "Click here to see this week's exclusive deals.",
                       "Free shipping on all orders, no questions asked.",
                       "Act now to get an extra discount."]},
        {"subjects": ["Earn money from home", "Make {amount} a day online", "Job opportunity for you"],
         "sentences": ["Earn {amount} per week working from home, no experience needed.",
                       "We are hiring people to process payments from home, high pay and flexible hours.",
                       "Reply to this email with your details to get started.",
                       "This is a once in a lifetime opportunity to change your finances."]},
        {"subjects": ["Take our survey and get a free gift", "Your opinion matters", "You have been selected"],
         "sentences": ["You have been selected to take a short survey about your shopping habits.",
                       "Complete the survey and receive a free gift card.",
                       "It takes only two minutes, start now.",
                       "Offer valid for the first 100 participants."]},
        {"subjects": ["Your subscription is about to renew", "Manage your preferences", "We miss you"],
         "sentences": ["Your subscription will renew soon, click here to manage your preferences.",
                       "We noticed you have not logged in for a while, come back and see what is new.",
                       "You can cancel anytime by visiting the link below.",
                       "Update your preferences to keep getting offers."]},
        {"subjects": ["Hot stock tip inside", "Crypto opportunity", "Business proposal"],
         "sentences": ["This penny stock is about to triple in value, buy before Monday.",
                       "Join our crypto group and double your investment in 30 days.",
                       "I have a confidential business proposal that will benefit us both, please reply.",
                       "Unclaimed funds may be waiting for you, check your eligibility today.",
                       "Guaranteed returns with zero risk."]},
    ],
    "legitimate": [
        {"subjects": ["Weekly sync tomorrow", "Meeting notes", "Agenda for Thursday", "Reminder: project review"],
         "sentences": ["A reminder that our weekly sync is tomorrow at {time} in the main conference room.",
                       "Please add your updates to the shared document before the meeting.",
                       "I have attached the notes from today's discussion, let me know if I missed anything.",
                       "The agenda for Thursday's review is below, feel free to suggest additions.",
                       "Could you share the latest numbers before we meet?",
                       "Thanks for your help on this, I appreciate it."]},
        {"subjects": ["Build deployed to staging", "Pull request review", "Bug report follow up"],
         "sentences": ["The latest build passed all tests and has been deployed to staging.",
                       "I left a few comments on your pull request, mostly minor suggestions.",
                       "Could you take a look at the failing unit test when you have a moment?",
                       "The release is planned for next Tuesday if QA signs off.",
                       "I have updated the documentation to reflect the new endpoints."]},
        {"subjects": ["Your order {order} has shipped", "Thanks for your purchase", "Receipt for your payment"],
         "sentences": ["Thank you for your order, it has shipped and should arrive on Thursday.",
                       "You can track your package from the orders page in your account.",
                       "Your payment of {amount} was received, a receipt is attached for your records.",
                       "If you have any questions about your order, reply to this email or contact our support team."]},
        {"subjects": ["Reset your password", "New sign-in to your account", "Your verification code"],
         "sentences": ["You requested a password reset for your account, use the link below within one hour.",
                       "If you did not make this request you can safely ignore this email.",
                       "We noticed a new sign-in from a Chrome browser on Windows, if this was you no action is needed.",
                       "Your verification code is {order}, do not share it with anyone, our staff will never ask for it."]},
        {"subjects": ["This week's top stories", "Monthly newsletter", "Upcoming events"],
         "sentences": ["Here are this week's top stories and upcoming events from our community.",
                       "Read the full article on our website.",
                       "You are receiving this email because you subscribed, you can unsubscribe at any time using the link in the footer.",
                       "Join us for the workshop next Saturday, registration is free."]},
        {"subjects": ["Updated leave policy", "Assignment deadline extended", "Lunch on Friday?", "Invoice for last month"],
         "sentences": ["Please review the updated leave policy on the intranet and reach out to HR with any questions.",
                       "The assignment deadline has been extended to Monday, submit it through the course portal as usual.",
                       "Are you free for lunch on Friday, let me know what works for you.",
                       "Attached is last month's invoice for the consulting work, payment terms are net 30 as agreed."]},
    ],
}
SHARED = ["Thank you.", "If you have any questions please contact support.", "Please do not reply to this email.",
          "Please log in to your account to continue.", "Have a great day.", "Let me know if you need anything else."]
GREETINGS = {
    "phishing": ["Dear customer,", "Dear user,", "Dear account holder,", "Hello,", "Attention,", "Dear {brand} user,", "Dear valued member,"],
    "suspicious": ["Hello,", "Hi there,", "Dear friend,", "Dear customer,", "Hi {name},"],
    "legitimate": ["Hi {name},", "Hello {name},", "Hi team,", "Dear {name},", "Hello,", "Good morning,"],
}
CLOSINGS = {"phishing": ["Security Team", "Customer Support", "Account Services", "{brand} Support"],
            "suspicious": ["The Promotions Team", "Customer Care", "Best regards", "Marketing Team"],
            "legitimate": ["Thanks, {name}", "Best regards, {name}", "Regards, {name}", "Cheers, {name}", "Thanks"]}
CTA = ["Click here: {url}", "Verify now: {url}", "Log in here: {url}", "{url}", "Secure link: {url}", "Details: {url}"]
URL_PROB = {"phishing": 0.8, "suspicious": 0.7, "legitimate": 0.35}


def make_email(label: str, rng: random.Random) -> dict:
    theme = rng.choice(THEMES[label])
    ctx = {"brand": rng.choice(BRANDS), "name": rng.choice(NAMES), "order": str(rng.randint(10000, 99999)),
           "amount": rng.choice(["$%d" % rng.randint(20, 900), "Rs. %d" % rng.randint(500, 50000)]),
           "time": rng.choice(["9:30", "10:30", "2:00", "4:15"]), "url": f"https://example.test/{rng.randint(1000, 9999)}"}
    subject = rng.choice(theme["subjects"]).format(**ctx)
    sentences = rng.sample(theme["sentences"], min(rng.randint(2, 4), len(theme["sentences"])))
    if rng.random() < 0.35:
        sentences.insert(rng.randrange(len(sentences) + 1), rng.choice(SHARED))
    lines = [rng.choice(GREETINGS[label]), " ".join(sentences)]
    if rng.random() < URL_PROB[label]:
        lines.append(rng.choice(CTA))
    lines.append(rng.choice(CLOSINGS[label]))
    body = "\n\n".join(lines).format(**ctx)
    if label == "phishing" and rng.random() < 0.15:
        subject = subject.upper()
    return {"subject": subject, "body": body, "label": label}


def generate(n_per_class: int = 1200, seed: int = 42, noise: float = 0.03):
    rng = random.Random(seed)
    rows = []
    for label in config.LABELS:
        rows += [make_email(label, rng) for _ in range(n_per_class)]
    for r in rows:  # label noise keeps the task from being trivially separable
        if rng.random() < noise:
            r["label"] = rng.choice([l for l in config.LABELS if l != r["label"]])
    rng.shuffle(rows)
    return rows


def write_csv(path: Path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["subject", "body", "label"])
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-class", type=int, default=1200)
    ap.add_argument("--out", default=str(config.DATASET_PATH))
    args = ap.parse_args()
    write_csv(Path(args.out), generate(args.per_class))
    print(f"Wrote {args.per_class * 3} emails to {args.out}")
