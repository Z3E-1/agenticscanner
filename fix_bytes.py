with open('agenticscanner/agents/_agp_common.py', 'rb') as f:
    content = f.read()

# Replace \\\\" (which is \\" in the actual bytes) with "
content = content.replace(b'\\\\"', b'"')

with open('agenticscanner/agents/_agp_common.py', 'wb') as f:
    f.write(content)

print('Fixed escaping in bytes')