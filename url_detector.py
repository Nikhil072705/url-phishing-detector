import re
import tldextract
url = input("Enter URL to analyze:")
ext = tldextract.extract(url)
domain = ext.domain 
score=0
reasons=[]
print("You entered:",url)

if len(url)>50:
    print("URL is too long -- potentially suspicious ⚠️")
    score += 1
    reasons.append("URL is too long")
else:
    print("URL length is reasonable.☑️")

suspicious_keywords = ["login", "secure", "account", "update", "verify", "password", "bank", "paypal", "ebay", "amazon", "free", "offer", "click", "win", "prize"] 
if any(keyword in url.lower() for keyword in suspicious_keywords):
    print("URL contains suspicious keywords -- potentially phishing! ⚠️")
    score += 1
    reasons.append("URL contains suspicious keywords")
else:
    print("No suspicious keywords found in URL.☑️") 


if re.match(r"http[s]?://\d+\.\d+\.\d+\.\d+", url):
    print("URL uses an IP address instead of a domain name -- potentially suspicious! ⚠️")
    score += 1
    reasons.append("URL uses IP address")
else:
    print("No IP address found in URL.☑️")

if url.startswith("https://"): 
    print("URL uses HTTPS -- more secure.☑️")
else:
    print("URL does not use HTTPS -- potentially less secure! ⚠️")
    score += 1
    reasons.append("URL does not use HTTPS")

if len(domain) > 12 or domain.count("-") > 2:
    score += 2
    reasons.append("Domain name is unusually long or contains many hyphens")
    print("Domain name is unusually long or contains many hyphens -- potentially suspicious! ⚠️")    

if "trycloudflare.com" in url:
    score += 2
    reasons.append("URL contains 'trycloudflare.com' which is often used in phishing attacks")
    print("URL contains 'trycloudflare.com' which is often used in phishing attacks -- potentially suspicious! ⚠️")  

print("\n    Final Results    ")  
print("Suspicious Score:",score)
if score >=4:
    print("This URL is likely a phishing attempt! 🚨")
elif score >=2:
    print("This URL has some suspicious elements. Be cautious! ⚠️")
else:
    print("This URL appears to be safe. ☑️")

print("\nReasons for suspicion:")
for reason in reasons:
    print("- " + reason)   
