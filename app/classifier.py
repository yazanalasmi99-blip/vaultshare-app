from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline


def _build_synthetic_dataset() -> tuple[list[str], list[int]]:
    texts: list[str] = []
    labels: list[int] = []

    cred_templates = [
        "api_key=sk_test_{i}00000000000",
        "AKIAIOSFODNN7EXAMPLE{i}",
        "postgres://user:pass{i}@db.internal:5432/app",
        "Bearer eyJhbGciOiJIUzI1NiJ9.payload{i}.sig",
        "password: MySecretPass#{i} for staging",
        "ghp_exampleTokenValue{i}1234567890",
    ]
    normal_templates = [
        "Meeting moved to Thursday at 3 PM room {i}.",
        "Please review the Q{i} design notes before standup.",
        "Grocery list: apples, bread, milk, coffee #{i}.",
        "Thanks for deploying the docs update earlier {i}.",
        "Lunch at the cafeteria around noon today {i}.",
        "Drafting the release summary for sprint {i}.",
    ]

    for i in range(60):
        for tpl in cred_templates:
            texts.append(tpl.format(i=i))
            labels.append(1)
        for tpl in normal_templates:
            texts.append(tpl.format(i=i))
            labels.append(0)

    return texts, labels


class SensitivityClassifier:
    def __init__(self) -> None:
        texts, labels = _build_synthetic_dataset()
        self.pipeline = Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        analyzer="char_wb",
                        ngram_range=(3, 5),
                        min_df=2,
                        sublinear_tf=True,
                    ),
                ),
                ("clf", LogisticRegression(max_iter=1000)),
            ]
        )
        self.pipeline.fit(texts, labels)

    def predict(self, text: str) -> dict:
        prob = float(self.pipeline.predict_proba([text])[0][1])
        is_cred = prob >= 0.5
        return {
            "label": "credential" if is_cred else "ordinary",
            "credential_probability": round(prob, 4),
            "advisory": (
                "Looks like a credential. Consider a shorter expiry (e.g. 10-60 minutes)."
                if is_cred
                else "No obvious credential pattern detected."
            ),
        }
