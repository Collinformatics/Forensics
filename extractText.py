from pdfminer.high_level import extract_text


# Inputs
path = 'file.pdf'

# Extract text
text = extract_text(path)
print(text)

# Print first 500 characters
#print(text[:500])
