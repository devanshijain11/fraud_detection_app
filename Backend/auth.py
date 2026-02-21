from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, EmailStr
from pymongo import MongoClient
import re
import bcrypt

# -------------------- DB SETUP --------------------
client = MongoClient("mongodb://localhost:27017")
db = client["users"]
users_collection = db["secure_auth"]


# -------------------- APP --------------------
app = FastAPI()

# -------------------- PASSWORD POLICY --------------------
PASSWORD_REGEX = r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&]).{8,}$'

def validate_password(password: str) -> bool:
    return bool(re.match(PASSWORD_REGEX, password))

def hash_password(password: str) -> bytes:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())

def verify_password(password: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(password.encode(), hashed)

# -------------------- SCHEMA --------------------
class UserSignup(BaseModel):
    email: EmailStr
    password: str

# -------------------- SIGNUP API --------------------
@app.post("/signup")
def signup(user: UserSignup):
    # 1. Check if user already exists
    if users_collection.find_one({"email": user.email}):
        raise HTTPException(status_code=400, detail="User already exists")

    # 2. Enforce password policy
    if not validate_password(user.password):
        raise HTTPException(
            status_code=400,
            detail="Password must be at least 8 characters and include uppercase, lowercase, number, and special character"
        )

    # 3. Hash password
    hashed_password = hash_password(user.password)

    # 4. Store user
    users_collection.insert_one({
        "email": user.email,
        "password": hashed_password
    })

    return {"message": "Signup successful"}
