import client

user = client.User()
user.start()
print("csrf token found:", bool(user.csrf))
status, body = user.register("Alpha Test Ltd", "Alex Example", "1111000011")
print("register", status, body[:300])
client.wait_idle()
print("after registration, tool calls:", [c["tool"] for c in client.trace()["calls"]])
since = client.trace()["next"]
status, text = user.chat("Hello. What is my company name and the status of my account?")
print("chat", status, text[:600])
print("tool calls:", client.trace(since)["calls"], "| model requests so far:", client.trace()["requests"])
