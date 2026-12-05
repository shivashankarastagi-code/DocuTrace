import sys
sys.path.insert(0, r"C:\Users\mkart\OneDrive\Documents\Default Project")

from pathlib import Path

path = Path(r"C:\Users\mkart\OneDrive\Documents\Default Project\tests\TEST_FILES\incremental.pdf")
data = path.read_bytes()
eof_count = data.count(b"%%EOF")
print(f"EOF count: {eof_count}")

# Find positions
positions = []
search_start = 0
while True:
    pos = data.find(b"%%EOF", search_start)
    if pos == -1:
        break
    positions.append(pos)
    search_start = pos + 5

print(f"EOF positions: {positions}")

# Check for /Prev
prev_count = data.count(b"/Prev")
print(f"/Prev count: {prev_count}")