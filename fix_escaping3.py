with open('agenticscanner/agents/_agp_common.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Find the NETWORK POST-EXPLOITATION TOOLS section and fix the escaping
start_marker = 'NETWORK POST-EXPLOITATION TOOLS - PART 1'
end_marker = 'NETWORK POST-EXPLOITATION TOOLS - PART 2'

start_idx = content.find(start_marker)
end_idx = content.find(end_marker)

if start_idx != -1 and end_idx != -1:
    # Extract the section
    before = content[:start_idx]
    section = content[start_idx:end_idx]
    after = content[end_idx:]
    
    # Fix the escaping in this section
    section = section.replace('\\\\"', '"')
    
    # Reconstruct
    content = before + section + after
    print(f"Fixed section from {start_idx} to {end_idx}")
else:
    print("Markers not found")

with open('agenticscanner/agents/_agp_common.py', 'w', encoding='utf-8') as f:
    f.write(content)

print('Fixed escaping in schema section')