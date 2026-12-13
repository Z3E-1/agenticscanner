import re

with open('agenticscanner/agents/_agp_common.py', 'rb') as f:
    content = f.read()

# The issue: we need to replace \" that are string delimiters, not those inside JSON
# Pattern: \" followed by { or [ or } or ] or , or : or whitespace or end of string
# But NOT \" inside a {...} or [...]

# Simpler approach: restore the file from git and redo the edits properly
# For now, let's just fix the specific lines that have the issue

# First, let's decode to string and work with it
text = content.decode('utf-8')

# The problem is that we replaced \" inside JSON strings
# Let's fix the specific problematic patterns:
# 1. \"RHOSTS\" should be \"RHOSTS\" (keep the quotes)
# 2. But \"Module path...\" should be "Module path..."

# Actually, the issue is that the original file had proper escaping for JSON inside strings
# and our replacement broke it. Let's restore from a known good state and redo carefully.

# For now, let's just revert the file and redo the schema section properly
print("Need to restore and redo properly")

with open('agenticscanner/agents/_agp_common.py', 'wb') as f:
    f.write(content)

print("Reverted - need manual fix")