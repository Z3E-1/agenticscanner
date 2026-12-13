with open('agenticscanner/agents/_agp_common.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Fix the double-escaped quotes issue
content = content.replace('\\\\"', '"')

with open('agenticscanner/agents/_agp_common.py', 'w', encoding='utf-8') as f:
    f.write(content)

print('Fixed escaping')