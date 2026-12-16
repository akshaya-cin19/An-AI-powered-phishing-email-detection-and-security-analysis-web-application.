"""Demo emails shown in the UI's example picker (all addresses and domains are fictional)."""

SAMPLES = [
    {
        "id": "bank-phish", "title": "Bank account suspension (phishing)",
        "sender": '"HDFC Bank Security" <alerts@hdfc-secure-verify.top>',
        "subject": "URGENT: Your account will be suspended within 24 hours",
        "body": ("Dear Customer,\n\nWe detected unusual activity on your HDFC Bank account and it has been temporarily limited. "
                 "To restore access you must verify your identity immediately. Failure to confirm your password and card details "
                 "within 24 hours will result in permanent suspension.\n\nLog in here: http://hdfcbank.secure-verify.top/login?id=88231\n\n"
                 "Security Team"),
        "headers": ("From: \"HDFC Bank Security\" <alerts@hdfc-secure-verify.top>\nReply-To: <helpdesk.claims@mailbox-support.xyz>\n"
                    "Return-Path: <bounce@mailbox-support.xyz>\nSubject: URGENT: Your account will be suspended within 24 hours\n"
                    "Message-ID: <77a1@mailbox-support.xyz>\nDate: Tue, 15 Dec 2026 09:12:44 +0530\n"
                    "Authentication-Results: mx.example.net; spf=fail smtp.mailfrom=mailbox-support.xyz; dkim=none; dmarc=fail"),
    },
    {
        "id": "paypal-ip", "title": "PayPal invoice with IP link (phishing)",
        "sender": '"PayPal Billing" <service@paypa1-billing.com>',
        "subject": "Invoice 48213 attached - unauthorized transaction of $489",
        "body": ("Hello,\n\nAn unauthorized transaction of $489 was made from your account. Please open the attached invoice and sign in "
                 "with your email password to dispute it.\n\nDispute now: http://203.0.113.45/paypal/resolve.php\n\nAccount Services"),
        "headers": "",
    },
    {
        "id": "promo", "title": "Work-from-home offer (suspicious)",
        "sender": "Career Team <offers@jobs-global-hire.click>",
        "subject": "Earn $500 a day working from home",
        "body": ("Hi there,\n\nWe are hiring people to process payments from home, high pay and flexible hours, no experience needed. "
                 "Reply to this email with your details to get started.\n\nSee the details: https://bit.ly/3xYzJob\n\nMarketing Team"),
        "headers": "",
    },
    {
        "id": "team-meeting", "title": "Team meeting reminder (legitimate)",
        "sender": "Priya Raman <priya.raman@acme-corp.com>",
        "subject": "Weekly sync tomorrow at 10:30",
        "body": ("Hi team,\n\nA reminder that our weekly sync is tomorrow at 10:30 in the main conference room. Please add your updates "
                 "to the shared document before the meeting.\n\nAgenda: https://acme-corp.com/wiki/weekly-sync\n\nThanks, Priya"),
        "headers": ("From: Priya Raman <priya.raman@acme-corp.com>\nReturn-Path: <priya.raman@acme-corp.com>\n"
                    "Message-ID: <CAF1234@mail.acme-corp.com>\nDate: Tue, 15 Dec 2026 16:40:02 +0530\n"
                    "Authentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass"),
    },
    {
        "id": "order", "title": "Order shipped (legitimate)",
        "sender": '"Amazon.in" <shipment-tracking@amazon.in>',
        "subject": "Your order 40231 has shipped",
        "body": ("Hello Karthik,\n\nThank you for your order, it has shipped and should arrive on Thursday. You can track your package from "
                 "the orders page in your account: https://www.amazon.in/gp/your-account/order-history\n\nIf you have any questions "
                 "about your order, contact our support team.\n\nAmazon.in"),
        "headers": ("From: \"Amazon.in\" <shipment-tracking@amazon.in>\nReturn-Path: <bounce@amazon.in>\nMessage-ID: <0102abc@email.amazon.in>\n"
                    "Date: Mon, 14 Dec 2026 11:02:10 +0530\nAuthentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass"),
    },
]
