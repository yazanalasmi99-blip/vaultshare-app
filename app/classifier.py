"""Advisory only. Three classes, trained on synthetic text, compared with a regex baseline."""
import re
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

TRAIN = {
    "ordinary": ["meeting moved to {} pm", "please review the design notes {}", "buy milk and bread {}",
                 "the release is on sprint {}", "lunch at noon in room {}", "thanks for the update {}"],
    "credential": ["password: Qx{}!secret", "api_key=sk_live_{}abcdef", "token ghp_{}ZXCVbnm123",
                   "postgres://admin:pw{}@db:5432/app", "the wifi pass is Blue{}sky!", "AKIA{}EXAMPLEKEY"],
    "personal": ["my phone number is 07900{}123", "email me at sara{}@mail.com", "national id 99810{}4567",
                 "born 12/03/19{} in Irbid", "home address: {} University Street", "IBAN JO94CBJO00100000000{}"],
}
# Extra varied examples (different wording from the evaluation sets).
_WORDS = ["Nova", "Tiger", "Maple", "Orbit", "Cedar"]
EXTRA = {
    "ordinary": ["see you at {n} tomorrow", "the homework is due on day {n}", "I fixed the bug in the {w} page",
        "we need {n} more chairs", "the {w} project looks good", "did you update the password screen design",
        "room {n} is booked for the class", "the bus was {n} minutes late", "gate {n} opens at noon",
        "good luck in your exam", "the app crashed again today", "read section {n} of the book"],
    "credential": ["the wifi password is {w}{n}!", "door pin {n}7", "use code {n}93 for the alarm",
        "PASS={w}_{n}#", "login: user{n} / {w}{n}", "passcode for the locker is {n}5",
        "APP_KEY={w}{n}xYz9", "access token: ghs-{n}-{w}Qw", "amqp://svc:{w}{n}@host/queue",
        "admin pwd {w}@{n}", "the vault combination is {n}-2{n}-0{n}", "sk_prod_{n}{w}Lm4"],
    "personal": ["text me on 078{n}45678", "{w}.user{n}@example.net", "passport no K{n}88231",
        "I live in flat {n}, {w} Road", "born in March 19{n}", "I have diabetes since {n}",
        "university number 2021{n}77", "my monthly income is {n}0 dinars",
        "her name is {w} Ahmad Saleh", "my national number is 2000{n}1234",
        "bank account {n}00456789", "emergency contact: my mother, 079{n}11111"],
}
for _label, _templates in EXTRA.items():
    TRAIN[_label] = TRAIN[_label] + [t.replace("{w}", _WORDS[i % 5]).replace("{n}", "{}") for i, t in enumerate(_templates)]
TEST = [
    ("can we talk after the lecture", "ordinary"), ("the report has 14 pages", "ordinary"),
    ("I forgot to water the plants", "ordinary"), ("version 2.0 ships on Monday", "ordinary"),
    ("reset your password when you can", "ordinary"),
    ("pwd = Tiger#2024", "credential"), ("the login code for the server is hunter22", "credential"),
    ("Authorization: Bearer eyJhbGciOi.abc.def", "credential"), ("mysql://root:toor@localhost/shop", "credential"),
    ("secret_key=9f8a7b6c5d4e", "credential"),
    ("call me on +962 79 555 1234", "personal"), ("omar.k@example.org is my address", "personal"),
    ("my ID number is 2001234567", "personal"), ("I live at 7 Garden Road, Amman", "personal"),
    ("date of birth: 5 May 2003", "personal"),
]
ADVICE = {"ordinary": "No obvious sensitive pattern.",
          "credential": "Looks like a credential: use a short expiry and a passphrase.",
          "personal": "Looks like personal data: use a short expiry."}


def regex_baseline(text: str) -> str:
    if re.search(r"(?i)password|pwd|api_key|secret|token|bearer|://\S+:\S+@|AKIA", text):
        return "credential"
    if re.search(r"\S+@\S+\.\w+|\+?\d[\d ]{8,}|(?i:address|birth|IBAN)", text):
        return "personal"
    return "ordinary"


class SensitivityClassifier:
    def __init__(self):
        rows = [(t.replace("{}", str(i)), label) for label, ts in TRAIN.items() for t in ts for i in range(10, 40)]
        self.model = make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5)),
                                   LogisticRegression(max_iter=1000))
        self.model.fit(*zip(*rows))

    def predict(self, text: str) -> dict:
        label = str(self.model.predict([text])[0])
        return {"label": label, "advisory": ADVICE[label]}


def report():
    from tests.eval_30 import TEST30
    c = SensitivityClassifier()
    for title, data in (("old 15", TEST), ("new 30", TEST30)):
        for name, fn in (("model", lambda t: c.predict(t)["label"]), ("regex", regex_baseline)):
            print(title, name, f"{sum(fn(t) == y for t, y in data)}/{len(data)}")
    for t, y in TEST30:
        if c.predict(t)["label"] != y:
            print("  model wrong:", t, "->", c.predict(t)["label"], "| true:", y)


if __name__ == "__main__":
    report()
