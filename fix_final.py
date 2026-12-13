with open('agenticscanner/agents/_agp_common.py', 'rb') as f:
    content = f.read()

# Replace all occurrences of \\\\" (which is \\" in the file) with "
# In the file bytes, \\" is represented as \\\\" (two backslashes + quote)
# In Python bytes literal, that's b'\\\\\\"'
content = content.replace(b'\\\\\\"', b'"')

with open('agenticscanner/agents/_agp_common.py', 'wb') as f:
    f.write(content)

print('Fixed all escaping in bytes')