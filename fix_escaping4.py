with open('agenticscanner/agents/_agp_common.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Replace all double-escaped quotes in the entire file
# The pattern is \\\\\" which should become \"
# But in Python string, \\\\ is a literal backslash, so we need to replace \\\\\" with \"
content = content.replace('\\\\"', '"')

with open('agenticscanner/agents/_agp_common.py', 'w', encoding='utf-8') as f:
    f.write(content)

print('Fixed all escaping')