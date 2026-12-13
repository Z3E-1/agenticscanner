with open('agenticscanner/agents/_agp_common.py', 'rb') as f:
    content = f.read()

# Replace \" (backslash + quote) with just "
content = content.replace(b'\\"', b'"')

with open('agenticscanner/agents/_agp_common.py', 'wb') as f:
    f.write(content)

print('Fixed all escaping - replaced backslash-quote with quote')