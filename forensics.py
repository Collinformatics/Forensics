import cv2
import exifread
import fitz
import numpy as np
import os
from PIL import Image, ImageEnhance
from pypdf import PdfReader
import subprocess
import sys



# Inputs
path = 'doc.jpg'



class Forensics:
    def __init__(self, path):
        self.path = path


    def printFileName(self, go=False):
        if go or __name__ != '__main__':
            print(f'File: {os.path.basename(self.path)}\n')


    def binwalk(self):
        self.printFileName()
        print(f'Binwalk:')
        result = subprocess.check_output(['binwalk', self.path])
        for l in result.splitlines():
            print(l.decode('utf-8'))
        print()


    # =============================== Document Processing ================================
    def getInfo(self):
        print(f'Info:')
        doc = fitz.open(self.path)
        print(f'* Revisions: {doc.xref_length()}')
        print(f'* Repaired doc: {doc.is_repaired}\n')


    def getMetadata(self):
        self.printFileName()
        print(f'Metadata:')
        doc = fitz.open(self.path)
        meta = doc.metadata
        for k, v in meta.items():
            print(f'*  {k}: {v}')
        print()


    def findAnnotations(self):
        self.printFileName()
        print('Annotations:')
        doc = fitz.open(self.path)
        annotate = False
        for xref in range(1, doc.xref_length()):
            obj = doc.xref_object(xref)
            if "Annot" in obj:
                annotate = True
                print(f"* Annotation found in object {xref}")
        if not annotate:
            print("* No annotation found")
        print()


    def signatures(self):
        self.printFileName()
        print('Signatures:')
        doc = fitz.open(self.path)
        sig = False
        for xref in range(1, doc.xref_length()):
            if "/Sig" in doc.xref_object(xref):
                sig = True
                print("* Digital signature found")
        if not sig:
            print("* No digital signatures were found")
        print()


    def readPDF(self):
        #if '.pdf' in self.path:
        self.printFileName()
        reader = PdfReader(self.path)
        print('Metadata B:')
        meta = reader.metadata
        for k, v in meta.items():
            print(f'* {k}: {v}')
        print()

        for page in reader.pages:
            print(page)


    def getText(self):
        self.printFileName()
        from pdfminer.high_level import extract_text

        # Extract text
        print('Extracting text:')
        text = extract_text(self.path)
        print(f'{text}\n')


    # ================================= Image Processing =================================
    def exif(self):
        self.printFileName()

        with open(self.path, "rb") as f:
            tags = exifread.process_file(f)

        interesting = [
            "Image Software",
            "EXIF DateTimeOriginal",
            "EXIF DateTimeDigitized",
            "Image DateTime",
            "GPS GPSLatitude",
            "GPS GPSLongitude",
            "Image Make",
            "Image Model",
        ]

        print(f'Exif:')
        print(f'Interesting Tags: {len(interesting)}')
        for k in interesting:
            if k in tags:
                print(f'* {k}: {tags[k]}')
            else:
                print(f'* {k}: None')
        print()

        if len(tags) > 0:
            print(f'Found Tags: {len(tags)}')
            for tag, value in tags.items():
                print(f'* {tag}: {value}')
            print()
        else:
            print(f'Found Tags: {len(tags)}')
            print(f'* None: None')
            print()


    def imageMode(self):
        self.printFileName()
        img = Image.open(self.path)
        print(f'Image Mode: {img.mode}')
        if img.mode == "RGBA":
            r, g, b, a = img.split()
            a.show()
        if img.mode == "P":
            palette = img.getpalette()
            print(palette[:30])
        print()


    def unredactImgPIL(self):
        self.printFileName()
        print('Unredacting with: Pillow')

        # Load image
        img = Image.open(self.path).convert("RGB")

        # Set params
        contrast = [1.5, 3, 5, 7]
        brightness = [1.2, 1.5, 2.0]

        for c in contrast:
            for b in brightness:
                img = ImageEnhance.Contrast(img).enhance(c)
                img = ImageEnhance.Brightness(img).enhance(b)
                img.show(title=f"C={c}, B={b}")
        print()


    def unredactCV2(self):
        self.printFileName()
        print('Unredacting with: CV2')

        # Load image
        img = cv2.imread(path)
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

        # Set params
        alpha = np.arange(1, 4, 1)
        beta = np.arange(0.5, 2, 0.5)
        kernel = [5,9,15]

        for a in alpha:
            for b in beta:
                for k in kernel:
                    sharp = cv2.addWeighted(
                        gray, # src1
                        a, # alpha (subtle: 1.2, std: 2, aggressive: 2.8)
                        cv2.GaussianBlur(gray, (k,k), 0),  # src2
                        -b, # beta
                        1 # gamma
                    )
                    cv2.imshow(f"a={a}_b={b}_k={k}", sharp)
                    cv2.waitKey(0)
        print()



if __name__ == '__main__':
    f = Forensics(path)
    f.printFileName(True)
    f.binwalk()
    f.getInfo()

    if any(ext in f.path for ext in ['.pdf', '.docx']):
        f.getMetadata() # Metadata
        f.signatures() # Signatures
        f.findAnnotations()
        f.readPDF() # Read
        f.getText()
    elif any(ext in f.path for ext in ['.jpeg', '.jpg', '.png', '.tif']):
        f.exif()
        f.imageMode()
        f.unredactCV2()
        #f.unredactImgPIL()
