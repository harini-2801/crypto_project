

# ========================================
# NEXT CELL
# ========================================import pandas as pd
import hashlib
import random
import string
import re
from collections import defaultdict

print("All dependencies loaded successfully")


class KeyGenerator:
    
    def __init__(self, key_length):
        
        self.key_length = key_length
    
    def generate_random_key(self):
       
        characters = string.ascii_letters + string.digits
        
        key_chars = []
        
        for i in range(self.key_length):
            chosen_char = random.choice(characters)
            key_chars.append(chosen_char)
        
        key = "".join(key_chars)
        return key
    
    def generate_keys(self):
   
        K_enc = self.generate_random_key()
        K_idx = self.generate_random_key()
        
        return K_enc, K_idx


key_gen = KeyGenerator(key_length=32)

K_enc, K_idx = key_gen.generate_keys()

print("Encryption Key (K_enc):", K_enc)
print("Index Key (K_idx):", K_idx)

class SimpleEncryption:
    
    def __init__(self, key):
        self.key = key
    
    def xor_transform(self, text):
     
        output_chars = []
        
        for i in range(len(text)):
            t_char = text[i]
            k_char = self.key[i % len(self.key)]
            
            transformed = chr(ord(t_char) ^ ord(k_char))
            output_chars.append(transformed)
        
        return "".join(output_chars)
    
    def encrypt(self, plaintext):

        # Round 1
        r1 = self.xor_transform(plaintext)
        
        # Round 2 (reverse + xor)
        r2 = self.xor_transform(r1[::-1])
        
        # Round 3
        r3 = self.xor_transform(r2)
        
        return r3
    
    def decrypt(self, ciphertext):

        r1 = self.xor_transform(ciphertext)
        r2 = self.xor_transform(r1[::-1])
        r3 = self.xor_transform(r2)
        
        return r3


encryption_engine = SimpleEncryption(K_enc)

test_text = "secure document test"

encrypted = encryption_engine.encrypt(test_text)
decrypted = encryption_engine.decrypt(encrypted)

print("\nEncryption Test:")
print("Original:", test_text)
print("Decrypted:", decrypted)

class CustomHMAC:
    
    def __init__(self, key):
        self.key = key
    
    def generate_token(self, message):
        """
        Generates token using SHA256(key + message)
        """
        combined = self.key + message
        token = hashlib.sha256(combined.encode()).hexdigest()
        
        return token


# Initialize HMAC engine
hmac_engine = CustomHMAC(K_idx)

# Test
print("\nHMAC Test:", hmac_engine.generate_token("diabetes"))

file_path = r"C:\Users\harin\Downloads\archive (4)\train.csv"

df = pd.read_csv(file_path)

print("Dataset Loaded")
print("Shape:", df.shape)

print("\nColumns:")
print(df.columns.tolist())

print("\nPreview:")
print(df.head(3))

class DocumentBuilder:
    
    def build_document(self, row):
        """
        Construct document using ONLY Title + Description
        """
        
        title = str(row["Title"])
        description = str(row["Description"])
        
        document = title + " " + description
        
        return document


doc_builder = DocumentBuilder()

# Test
sample_doc = doc_builder.build_document(df.iloc[0])

print("\nSample Document:")
print(sample_doc[:300])

class DocumentEncryptor:
    
    def __init__(self, encryption_engine, doc_builder):
        self.encryption_engine = encryption_engine
        self.doc_builder = doc_builder
        
        # Client-side (plaintext)
        self.plain_documents = {}
        
        # Server-side (encrypted)
        self.encrypted_documents = {}
    
    def process_documents(self, dataframe):
        
        print("\nEncrypting Documents...\n")
        
        for doc_id, row in dataframe.iterrows():
            
            # Build document
            document = self.doc_builder.build_document(row)
            
            # Store plaintext (client side)
            self.plain_documents[doc_id] = document
            
            # Encrypt document
            encrypted_doc = self.encryption_engine.encrypt(document)
            
            # Store encrypted (server side)
            self.encrypted_documents[doc_id] = encrypted_doc
        
        print("Total Documents Encrypted:", len(self.encrypted_documents))
    
    def get_plain_documents(self):
        return self.plain_documents
    
    def get_encrypted_documents(self):
        return self.encrypted_documents


# Run encryption
doc_encryptor = DocumentEncryptor(encryption_engine, doc_builder)
doc_encryptor.process_documents(df)

plain_documents = doc_encryptor.get_plain_documents()
encrypted_documents = doc_encryptor.get_encrypted_documents()

print("\nSample Encrypted Document:")
sample_id = list(encrypted_documents.keys())[0]
print(encrypted_documents[sample_id][:150])

class TextProcessor:
    
    def clean_text(self, text):
        text = text.lower()
        text = re.sub(r'[^a-z0-9\s]', '', text)
        return text
    
    def extract_keywords(self, text):
        text = self.clean_text(text)
        words = text.split()
        
        # Remove small/noisy words
        keywords = []
        
        for word in words:
            if len(word) > 2:
                keywords.append(word)
        
        return keywords


text_processor = TextProcessor()

# Test
print("\nKeywords Test:")
print(text_processor.extract_keywords("Oil prices are rising rapidly!"))

class SecureIndex:
    
    def __init__(self, hmac_engine, text_processor):
        self.hmac_engine = hmac_engine
        self.text_processor = text_processor
        
        # token -> list of document IDs
        self.index = defaultdict(list)
    
    def build_index(self, plain_documents):
        
        print("\n[INDEX BUILDING STARTED]\n")
        
        for doc_id, document in plain_documents.items():
            
            # Step 1: Extract keywords
            keywords = self.text_processor.extract_keywords(document)
            
            # Step 2: Remove duplicates (important for efficiency)
            unique_keywords = list(set(keywords))
            
            print(f"\nDoc ID {doc_id} → {len(unique_keywords)} unique keywords")
            
            for keyword in unique_keywords:
                
                # Step 3: Generate secure token
                token = self.hmac_engine.generate_token(keyword)
                
                # Step 4: Map token → document ID
                self.index[token].append(doc_id)
        
        print("\n[INDEX BUILD COMPLETE]")
        print("Total unique tokens:", len(self.index))
    
    def get_index(self):
        return self.index

secure_index_obj = SecureIndex(hmac_engine, text_processor)
secure_index_obj.build_index(plain_documents)

secure_index = secure_index_obj.get_index()


test_keyword = "oil"

token = hmac_engine.generate_token(test_keyword)

print("\nKeyword:", test_keyword)
print("Token:", token)

if token in secure_index:
    print("Matching Documents:", secure_index[token][:10])
else:
    print("No documents found")

class Server:
    
    def __init__(self, encrypted_documents, secure_index):
        self.encrypted_documents = encrypted_documents
        self.secure_index = secure_index
    
    def show_storage_summary(self):
        print("\n[SERVER STORAGE]")
        print("Encrypted Documents:", len(self.encrypted_documents))
        print("Index Tokens:", len(self.secure_index))
        
        print("\nIMPORTANT:")
        print("Server DOES NOT store plaintext documents")
        print("Server DOES NOT know actual keywords ")
    
    def get_encrypted_documents(self):
        return self.encrypted_documents
    
    def get_index(self):
        return self.secure_index


server = Server(encrypted_documents, secure_index)
server.show_storage_summary()

class TrapdoorGenerator:
    
    def __init__(self, hmac_engine):
        self.hmac_engine = hmac_engine
    
    def generate_trapdoor(self, keyword):
        keyword = keyword.lower()
        trapdoor = self.hmac_engine.generate_token(keyword)
        
        return trapdoor


trapdoor_generator = TrapdoorGenerator(hmac_engine)

# Test
print("\nTrapdoor for 'oil':")
print(trapdoor_generator.generate_trapdoor("oil"))

class SearchServer:
    
    def __init__(self, server):
        self.server = server
    
    def search(self, trapdoors):
        
        print("\n[SERVER SEARCH STARTED]")
        
        result_ids = set()
        
        for trapdoor in trapdoors:
            
            print("\nChecking trapdoor:", trapdoor[:20], "...")
            
            if trapdoor in self.server.get_index():
                matched_docs = self.server.get_index()[trapdoor]
                print("Match found →", len(matched_docs), "documents")
                
                result_ids.update(matched_docs)
            else:
                print("No match for this trapdoor")
        
        print("\n[SERVER SEARCH COMPLETE]")
        return list(result_ids)


search_server = SearchServer(server)

# Test basic search
test_trapdoor = trapdoor_generator.generate_trapdoor("oil")
results = search_server.search([test_trapdoor])

print("\nReturned Doc IDs:", results[:10])


class Client:
    
    def __init__(self, encryption_engine):
        self.encryption_engine = encryption_engine
    
    def decrypt_documents(self, doc_ids, encrypted_documents):
       
        decrypted_docs = []
        
        for doc_id in doc_ids:
            encrypted_text = encrypted_documents[doc_id]
            decrypted_text = self.encryption_engine.decrypt(encrypted_text)
            
            decrypted_docs.append((doc_id, decrypted_text))
        
        return decrypted_docs
    
    def filter_results(self, decrypted_docs, real_query):
       
        filtered = []
        
        for doc_id, text in decrypted_docs:
            if real_query.lower() in text.lower():
                filtered.append((doc_id, text))
        
        return filtered


client = Client(encryption_engine)


class DecoyQueryEngine:
    
    def __init__(self):
        self.decoy_pool = [
            "sports", "weather", "music",
            "finance", "travel", "movies",
            "education", "politics", "health"
        ]
    
    def generate_queries(self, real_query, num_decoys=3):
        
        decoys = random.sample(self.decoy_pool, num_decoys)
        
        queries = [real_query] + decoys
        
        # Shuffle so server cannot guess position
        random.shuffle(queries)
        
        return queries


decoy_engine = DecoyQueryEngine()

# Test
print("Decoy Queries:", decoy_engine.generate_queries("oil"))

class SecureSearchSystem:
    
    def __init__(self, trapdoor_generator, decoy_engine, search_server, client, encrypted_documents):
        self.trapdoor_generator = trapdoor_generator
        self.decoy_engine = decoy_engine
        self.search_server = search_server
        self.client = client
        self.encrypted_documents = encrypted_documents
    
    def search(self, user_query):
        
        print("USER QUERY:", user_query)

        queries = self.decoy_engine.generate_queries(user_query)
        
        print("\n[STEP 1] Queries Sent to Server:")
        print(queries)
        
        trapdoors = []
        
        for q in queries:
            td = self.trapdoor_generator.generate_trapdoor(q)
            trapdoors.append(td)
        
        print("\n[STEP 2] Trapdoors (hidden tokens):")
        print(trapdoors[:3], "...")
        
        result_ids = self.search_server.search(trapdoors)
        
        print("\n[STEP 3] Server Returned IDs:")
        print(result_ids[:10])
        
        decrypted_docs = self.client.decrypt_documents(result_ids, self.encrypted_documents)
        
        final_results = self.client.filter_results(decrypted_docs, user_query)
        
        print("\n[STEP 4] FINAL FILTERED RESULTS:")
        
        for doc_id, text in final_results[:5]:
            print("\nDoc ID:", doc_id)
            print("Content:", text[:200])
        
        print("\n SEARCH COMPLETED SECURELY")
        
        return final_results


secure_system = SecureSearchSystem(
    trapdoor_generator,
    decoy_engine,
    search_server,
    client,
    encrypted_documents
)


secure_system.search("oil")

