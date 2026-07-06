import urllib.request
import os

def download_cryptojs():
    url = "https://cdnjs.cloudflare.com/ajax/libs/crypto-js/4.1.1/crypto-js.min.js"
    target_path = os.path.join("static", "crypto-js.min.js")
    
    print(f"Downloading CryptoJS from {url}...")
    try:
        # Create static folder if it doesn't exist
        os.makedirs("static", exist_ok=True)
        
        # Download and write file
        urllib.request.urlretrieve(url, target_path)
        print(f"Downloaded and saved to {target_path} (size: {os.path.getsize(target_path)} bytes)")
    except Exception as e:
        print("Error downloading CryptoJS:", e)

if __name__ == "__main__":
    download_cryptojs()
