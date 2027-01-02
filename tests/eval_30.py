# 30 fake sentences, written before the training data was expanded. Never train on these.
EVAL = {
"ordinary": ["can you send me the slides tonight", "the meeting room is on the third floor",
  "I changed the colour of the login button", "our team won the match 3-1", "order number 45 is ready",
  "remember to charge your laptop", "the password policy meeting is tomorrow",
  "chapter 12 starts on page 240", "happy birthday, enjoy your day", "the server was slow this morning"],
"credential": ["the router password is Falcon88#", "use 4821 as the door code", "DB_PASS=winter!Rain9",
  "my netflix login: maya / Sunset2025", "token=xoxb-7781-qpLmZ", "ssh root, pass: g7#Kd2!a",
  "the safe combination is 31-14-07", "stripe key sk_test_51Habc9XyZ", "redis://:s3cr3t@cache:6379",
  "PIN for the card is 9034"],
"personal": ["reach me at 0791234567", "lina.haddad@example.com", "my passport number is N1234567",
  "she lives in building 22, Al Noor Street", "I was born on 14 August 2001",
  "my blood type is O+ and I have asthma", "student ID 202110345",
  "IBAN GB33BUKB20201555555555", "his salary is 950 JD per month", "my full name is Sami Khaled Nasser"],
}
TEST30 = [(t, label) for label, ts in EVAL.items() for t in ts]
