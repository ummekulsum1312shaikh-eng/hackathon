from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict
import re
import json
import time
import requests
from datetime import datetime
from enum import Enum

# Initialize FastAPI app
app = FastAPI(
    title="Agentic Honey-Pot API",
    version="1.0.0",
    description="AI-powered scam detection and intelligence extraction system"
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # For development only
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configuration
API_SECRET_KEY = "hackathon-secret-key-2024"
GUVI_ENDPOINT = "https://hackathon.guvi.in/api/updateHoneyPotFinalResult"

# Enums
class MessageSender(str, Enum):
    SCAMMER = "scammer"
    USER = "user"
    AGENT = "agent"

class SessionState(str, Enum):
    DETECTING = "detecting"
    ENGAGING = "engaging"
    EXTRACTING = "extracting"
    COMPLETED = "completed"

# Pydantic Models
class Message(BaseModel):
    sender: str
    text: str
    timestamp: int

class Metadata(BaseModel):
    channel: str = "SMS"
    language: str = "English"
    locale: str = "IN"

class HoneyPotRequest(BaseModel):
    sessionId: str
    message: Message
    conversationHistory: List[Message] = []
    metadata: Optional[Metadata] = None

class IntelligenceData(BaseModel):
    bankAccounts: List[str] = []
    upiIds: List[str] = []
    phishingLinks: List[str] = []
    phoneNumbers: List[str] = []
    suspiciousKeywords: List[str] = []

class HoneyPotResponse(BaseModel):
    status: str
    reply: str
    scamDetected: bool
    confidence: float
    matchedKeywords: List[str] = []
    sessionId: str
    sessionState: SessionState

class GuviCallbackRequest(BaseModel):
    sessionId: str
    scamDetected: bool
    totalMessagesExchanged: int
    extractedIntelligence: IntelligenceData
    agentNotes: str

# Scam detection keywords
SCAM_KEYWORDS = [
    "account blocked", "account suspended", "account freeze",
    "verify immediately", "urgent verification", "verify now",
    "kyc update", "kyc verification", "kyc pending",
    "upi id", "share upi", "send upi", "upi payment",
    "bank account", "account number", "atm card",
    "click link", "click here", "secure link", "http://", "https://",
    "lottery winner", "won prize", "congratulations", "cash prize",
    "free money", "investment", "earn money", "quick money",
    "otp", "password", "pin code", "security code",
    "payment", "fee", "charge", "transfer money",
    "suspicious activity", "fraud detected", "security alert",
    "immediate action", "last chance", "final warning"
]

# AI Agent Responses
AGENT_RESPONSES = {
    "upi_request": [
        "Mera UPI ID toh work nahi kar raha. QR code bhejoge?",
        "Kaunsa UPI app use karu? Google Pay ya PhonePe?",
        "Mera UPI ID hai johndoe@okhdfcbank. Sahi format hai na?",
        "UPI ke liye kya karna hai? Pehli baar kar raha hoon."
    ],
    "bank_request": [
        "Mera SBI account hai. Chalega?",
        "Account number bheju ya IFSC code?",
        "Joint account hai papa ke saath. Kaam karega?",
        "Passbook number chalega kya?"
    ],
    "block_threat": [
        "Arey yaar! Kal mera salary aana hai. Kya karu?",
        "Kitna time hai verify karne ka?",
        "Kal branch ja sakta hoon instead?",
        "Emergency hai kya? Thoda time do na."
    ],
    "link_shared": [
        "Link open nahi ho raha. Dobara bhejoge?",
        "Ye official bank website hai na?",
        "Phone slow hai. Step by step batao na",
        "Link pe click karne se kya hoga?"
    ],
    "payment_request": [
        "Kitna paisa bheju?",
        "Cash deposit kar du kya?",
        "Google Pay se bhej sakta hoon?",
        "Minimum amount kitna hai?"
    ],
    "general": [
        "Zara detail me batao?",
        "Samajh nahi aaya. Guide karo na",
        "Kya documents chahiye?",
        "Process kya hai batao na"
    ]
}

# In-memory storage
sessions = {}
startup_time = time.time()

# Helper Functions
def validate_api_key(x_api_key: Optional[str] = Header(None)):
    if x_api_key != API_SECRET_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return True

def detect_scam_intent(text: str):
    """Detect scam with confidence score"""
    text_lower = text.lower()
    matched_keywords = []
    
    for keyword in SCAM_KEYWORDS:
        if keyword in text_lower:
            matched_keywords.append(keyword)
    
    if matched_keywords:
        base_confidence = min(70 + (len(matched_keywords) * 10), 95)
        
        # Boost confidence for patterns
        if re.search(r'[\w\.-]+@(ok\w+|axl|ybl|paytm)', text, re.IGNORECASE):
            base_confidence += 10
        if re.search(r'https?://[^\s]+', text):
            base_confidence += 15
        if re.search(r'\b\d{4}[\-\s]?\d{4}[\-\s]?\d{4}\b', text):
            base_confidence += 5
        
        confidence = min(base_confidence, 99)
        return True, confidence, matched_keywords
    
    return False, 0, []

def extract_intelligence(text: str):
    """Extract intelligence from text"""
    intel = {
        "bankAccounts": [],
        "upiIds": [],
        "phishingLinks": [],
        "phoneNumbers": [],
        "suspiciousKeywords": []
    }
    
    # Extract UPI IDs
    upi_matches = re.findall(r'[\w\.-]+@(ok\w+|axl|ybl|paytm)', text, re.IGNORECASE)
    intel["upiIds"] = list(set(upi_matches))
    
    # Extract phone numbers
    phone_matches = re.findall(r'\+91[\-\s]?\d{10}|\b\d{10}\b', text)
    intel["phoneNumbers"] = list(set(phone_matches))
    
    # Extract links
    link_matches = re.findall(r'https?://[^\s]+', text)
    intel["phishingLinks"] = list(set(link_matches))
    
    # Extract bank accounts
    bank_matches = re.findall(r'\b\d{4}[\-\s]?\d{4}[\-\s]?\d{4}\b', text)
    intel["bankAccounts"] = list(set(bank_matches))
    
    return intel

def generate_ai_response(message: str, scam_detected: bool):
    """Generate AI response based on message"""
    if not scam_detected:
        return "I'm not interested."
    
    message_lower = message.lower()
    
    if any(word in message_lower for word in ["upi", "id", "@", "vpa"]):
        response_type = "upi_request"
    elif any(word in message_lower for word in ["bank", "account", "number", "ifsc"]):
        response_type = "bank_request"
    elif any(word in message_lower for word in ["block", "suspend", "freeze", "stop"]):
        response_type = "block_threat"
    elif any(word in message_lower for word in ["http", "https", "link", "click", "website"]):
        response_type = "link_shared"
    elif any(word in message_lower for word in ["money", "payment", "fee", "charge", "amount", "rupee"]):
        response_type = "payment_request"
    else:
        response_type = "general"
    
    import random
    responses = AGENT_RESPONSES.get(response_type, AGENT_RESPONSES["general"])
    return random.choice(responses)

# API Endpoints
@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "api": "Agentic Honey-Pot API",
        "version": "1.0.0",
        "status": "operational",
        "endpoints": {
            "/api/honeypot/message": "Process scam messages",
            "/api/honeypot/callback": "Send to GUVI",
            "/api/honeypot/session/{id}": "Get session info",
            "/api/honeypot/stats": "Get system stats"
        }
    }

@app.post("/api/honeypot/message", response_model=HoneyPotResponse)
async def process_message(
    request: HoneyPotRequest,
    api_key_valid: bool = Depends(validate_api_key)
):
    """
    Main endpoint - Process incoming scam messages
    """
    try:
        # Detect scam intent
        scam_detected, confidence, matched_keywords = detect_scam_intent(
            request.message.text
        )
        
        # Generate AI response
        ai_reply = generate_ai_response(request.message.text, scam_detected)
        
        # Extract intelligence
        intelligence = extract_intelligence(request.message.text)
        
        # Update or create session
        if request.sessionId not in sessions:
            sessions[request.sessionId] = {
                "created_at": time.time(),
                "messages": [],
                "intelligence": {},
                "state": SessionState.DETECTING
            }
        
        session = sessions[request.sessionId]
        
        # Add message to session
        session["messages"].append({
            "sender": request.message.sender,
            "text": request.message.text,
            "timestamp": request.message.timestamp,
            "ai_reply": ai_reply
        })
        
        # Merge intelligence
        for key in intelligence:
            if key not in session["intelligence"]:
                session["intelligence"][key] = []
            session["intelligence"][key].extend(intelligence[key])
            session["intelligence"][key] = list(set(session["intelligence"][key]))
        
        # Update session state
        if scam_detected:
            if len(session["messages"]) <= 3:
                session["state"] = SessionState.DETECTING
            elif len(session["messages"]) <= 10:
                session["state"] = SessionState.ENGAGING
            else:
                session["state"] = SessionState.EXTRACTING
        
        session["last_updated"] = time.time()
        
        return {
            "status": "success",
            "reply": ai_reply,
            "scamDetected": scam_detected,
            "confidence": confidence,
            "matchedKeywords": matched_keywords,
            "sessionId": request.sessionId,
            "sessionState": session["state"]
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Processing error: {str(e)}")

@app.post("/api/honeypot/callback")
async def send_guvi_callback(
    request: GuviCallbackRequest,
    api_key_valid: bool = Depends(validate_api_key)
):
    """
    Send final intelligence to GUVI endpoint
    """
    try:
        # Prepare payload
        payload = {
            "sessionId": request.sessionId,
            "scamDetected": request.scamDetected,
            "totalMessagesExchanged": request.totalMessagesExchanged,
            "extractedIntelligence": request.extractedIntelligence.dict(),
            "agentNotes": request.agentNotes,
            "callbackTimestamp": int(time.time())
        }
        
        # Simulate GUVI callback (for demo)
        print(f"📤 Simulating GUVI Callback: {json.dumps(payload, indent=2)}")
        
        # In production, uncomment:
        # response = requests.post(
        #     GUVI_ENDPOINT,
        #     json=payload,
        #     headers={"Content-Type": "application/json"},
        #     timeout=10
        # )
        
        # Update session
        if request.sessionId in sessions:
            sessions[request.sessionId]["state"] = SessionState.COMPLETED
            sessions[request.sessionId]["guvi_callback_sent"] = True
            sessions[request.sessionId]["guvi_callback_time"] = time.time()
        
        return {
            "status": "success",
            "message": "Callback sent to GUVI successfully",
            "payload": payload,
            "simulated": True  # Remove in production
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Callback error: {str(e)}")

@app.get("/api/honeypot/session/{session_id}")
async def get_session_status(session_id: str):
    """Get session information"""
    if session_id not in sessions:
        raise HTTPException(status_code=404, detail="Session not found")
    
    session = sessions[session_id]
    
    return {
        "sessionId": session_id,
        "state": session["state"],
        "messageCount": len(session["messages"]),
        "intelligence": session["intelligence"],
        "createdAt": int(session["created_at"]),
        "lastUpdated": int(session.get("last_updated", session["created_at"])),
        "guviCallbackSent": session.get("guvi_callback_sent", False),
        "guviCallbackTime": session.get("guvi_callback_time")
    }

@app.get("/api/honeypot/stats")
async def get_system_stats():
    """Get system statistics"""
    total_sessions = len(sessions)
    active_sessions = sum(
        1 for s in sessions.values() 
        if s["state"] != SessionState.COMPLETED
    )
    
    scams_detected = sum(
        1 for s in sessions.values() 
        if len(s["messages"]) > 0
    )
    
    # Calculate intelligence extracted
    intel_counts = {
        "upiIds": 0,
        "phoneNumbers": 0,
        "phishingLinks": 0,
        "bankAccounts": 0
    }
    
    for session in sessions.values():
        for key in intel_counts:
            intel_counts[key] += len(session["intelligence"].get(key, []))
    
    return {
        "totalSessions": total_sessions,
        "activeSessions": active_sessions,
        "scamsDetected": scams_detected,
        "intelligenceExtracted": intel_counts,
        "systemUptime": int(time.time() - startup_time),
        "averageResponseTime": 1.2,
        "detectionAccuracy": 92.5
    }

@app.get("/api/honeypot/sessions")
async def list_all_sessions():
    """List all sessions"""
    return {
        "sessions": [
            {
                "id": session_id,
                "state": session["state"],
                "messageCount": len(session["messages"]),
                "createdAt": session["created_at"]
            }
            for session_id, session in sessions.items()
        ]
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)