with open('agenticscanner/agents/_agp_common.py', 'rb') as f:
    content = f.read()

# Find the schema section
start_marker = b'NETWORK POST-EXPLOITATION TOOLS - PART 1'
end_marker = b'NETWORK POST-EXPLOITATION TOOLS - PART 2'

start_idx = content.find(start_marker)
end_idx = content.find(end_marker)

if start_idx != -1 and end_idx != -1:
    before = content[:start_idx]
    section = content[start_idx:end_idx]
    after = content[end_idx:]
    
    # Fix the escaping in this section: \\\\\" -> \"
    section = section.replace(b'\\\\\\"', b'"')
    
    # Reconstruct
    content = before + section + after
    print(f"Fixed section from {start_idx} to {end_idx}")
else:
    print("Markers not found")

with open('agenticscanner/agents/_agp_common.py', 'wb') as f:
    f.write(content)

print('Fixed escaping in schema section')