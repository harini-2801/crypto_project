from flask import Flask, render_template, request, jsonify
import pandas as pd
import os
import json

app = Flask(__name__, template_folder='templates', static_folder='static')

# In-memory storage representing the Server Database
server_db = {
    "encrypted_documents": {},  # doc_id (str) -> ciphertext (str)
    "secure_index": {},          # token (str) -> list of doc_ids (int)
}

# Cache for the loaded raw dataset (AG News)
raw_dataset = []
class_mapping = {
    1: "World",
    2: "Sports",
    3: "Business",
    4: "Sci/Tech"
}

def load_dataset():
    global raw_dataset
    train_path = "train.csv"
    if not os.path.exists(train_path):
        print(f"Error: {train_path} not found!")
        return
    
    print("Loading AG News dataset for server...")
    # Load first 10,000 rows to keep memory usage low and operations fast
    df = pd.read_csv(train_path, nrows=10000)
    df = df.fillna("")
    
    raw_dataset = []
    for idx, row in df.iterrows():
        raw_dataset.append({
            "id": int(idx),
            "class_index": int(row["Class Index"]),
            "class_name": class_mapping.get(int(row["Class Index"]), "Unknown"),
            "title": str(row["Title"]),
            "description": str(row["Description"])
        })
    print(f"Loaded {len(raw_dataset)} documents successfully.")

# Load data on startup
load_dataset()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/status", methods=["GET"])
def get_status():
    return jsonify({
        "status": "ready",
        "dataset_loaded": len(raw_dataset) > 0,
        "total_available_docs": len(raw_dataset),
        "server_stored_docs": len(server_db["encrypted_documents"]),
        "server_stored_tokens": len(server_db["secure_index"])
    })


@app.route("/api/raw-documents", methods=["GET"])
def get_raw_documents():
    limit = request.args.get("limit", default=1000, type=int)
    # Ensure limit doesn't exceed available docs
    limit = min(limit, len(raw_dataset))
    return jsonify(raw_dataset[:limit])


@app.route("/api/upload-encrypted", methods=["POST"])
def upload_encrypted():
    data = request.get_json() or {}
    enc_docs = data.get("encrypted_documents", {})
    sec_idx = data.get("secure_index", {})
    
    # Store in memory
    server_db["encrypted_documents"] = {str(k): str(v) for k, v in enc_docs.items()}
    server_db["secure_index"] = {str(k): list(v) for k, v in sec_idx.items()}
    
    return jsonify({
        "success": True,
        "message": f"Successfully uploaded {len(enc_docs)} encrypted documents and {len(sec_idx)} index tokens.",
        "stored_docs": len(server_db["encrypted_documents"]),
        "stored_tokens": len(server_db["secure_index"])
    })


@app.route("/api/upload-single", methods=["POST"])
def upload_single():
    data = request.get_json() or {}
    doc_id = str(data.get("id"))
    ciphertext = str(data.get("ciphertext"))
    tokens = data.get("tokens", [])
    
    # Store the encrypted document
    server_db["encrypted_documents"][doc_id] = ciphertext
    
    # Map each keyword token (hash) to this document ID
    for token in tokens:
        t_str = str(token)
        if t_str not in server_db["secure_index"]:
            server_db["secure_index"][t_str] = []
        if int(doc_id) not in server_db["secure_index"][t_str]:
            server_db["secure_index"][t_str].append(int(doc_id))
            
    return jsonify({
        "success": True,
        "message": f"Document ID {doc_id} successfully secured.",
        "stored_docs": len(server_db["encrypted_documents"]),
        "stored_tokens": len(server_db["secure_index"])
    })


@app.route("/api/search", methods=["POST"])
def search():
    data = request.get_json() or {}
    trapdoors = data.get("trapdoors", [])
    
    # Perform search over the secure index
    matched_doc_ids = set()
    search_trace = []
    
    for td in trapdoors:
        td_str = str(td)
        matched = server_db["secure_index"].get(td_str, [])
        search_trace.append({
            "trapdoor": td_str,
            "match_found": len(matched) > 0,
            "matched_count": len(matched)
        })
        for doc_id in matched:
            matched_doc_ids.add(str(doc_id))
            
    # Retrieve the encrypted documents for all matched IDs
    matched_docs = {}
    for doc_id in matched_doc_ids:
        if doc_id in server_db["encrypted_documents"]:
            matched_docs[doc_id] = server_db["encrypted_documents"][doc_id]
            
    return jsonify({
        "success": True,
        "search_trace": search_trace,
        "matched_doc_count": len(matched_docs),
        "encrypted_documents": matched_docs
    })


@app.route("/api/server-data", methods=["GET"])
def get_server_data():
    # Return a slice of server data to keep UI load reasonable
    # Return first 100 docs and first 100 index keys for visualization
    doc_preview = {k: server_db["encrypted_documents"][k] for k in list(server_db["encrypted_documents"].keys())[:100]}
    idx_preview = {k: server_db["secure_index"][k] for k in list(server_db["secure_index"].keys())[:100]}
    
    return jsonify({
        "total_docs": len(server_db["encrypted_documents"]),
        "total_tokens": len(server_db["secure_index"]),
        "encrypted_documents_preview": doc_preview,
        "secure_index_preview": idx_preview
    })


@app.route("/api/reset", methods=["POST"])
def reset():
    server_db["encrypted_documents"] = {}
    server_db["secure_index"] = {}
    return jsonify({
        "success": True,
        "message": "Server database successfully cleared."
    })

if __name__ == "__main__":
    app.run(debug=True, port=5050)
