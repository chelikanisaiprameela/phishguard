# my phishing checker, just trying to catch fake links
import re

def check_link(url):
    score = 0
    print("\nchecking this link:", url)

    # if no https then its a bit sus
    if "https" not in url:
        score += 30
        print("no https found, not safe")

    # scammers mostly use ip address instead of name
    if re.search(r"[0-9]+.[0-9]+.[0-9]+.[0-9]+", url):
        score += 40
        print("ip address in url, looks fake")

    # if link is too long, probably hiding something
    if len(url) > 75:
        score += 20
        print("url is way too long")

    if "@" in url:
        score += 20
        print("has @ in it, weird")

    # these words are mostly in scam links
    bad_words = ["free", "offer", "win", "verify", "urgent", "login"]
    for word in bad_words:
        if word in url.lower():
            score += 10
            print("found a scammy word:", word)
            break

    print("final score:", score)

    if score >= 50:
        print("DANGER - dont click this link")
    elif score >= 20:
        print("hmm, be careful, looks a bit sus")
    else:
        print("looks safe to me")

link = input("paste link here: ")
check_link(link)