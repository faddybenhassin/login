import users from "../config/db.js";
import bcrypt from 'bcrypt'
import jwt from 'jsonwebtoken';

const JWT_SECRET = process.env.JWT_SECRET
const REFRESH_TOKEN_SECRET = process.env.REFRESH_TOKEN_SECRET

export async function login(req,res){
  try {
	const { email, password } = req.body;

	if(!email || !password){
	  return res.status(400).json({error:"all fields are required"})
	}

	const user = users.find(u => u.email === email)
	if(!user) return res.status(401).json({error: "Invalid email or password"})
	const isMatch = await bcrypt.compare(password, user.password);
	if (!isMatch) {
	  return res.status(401).json({message: "Invalid credentials."});
	}

	const payload = {username: user.username, email: user.email}

	// return access token and make refresh token
	const refreshToken = jwt.sign(payload, REFRESH_TOKEN_SECRET, {
	  expiresIn: '7d',
	  algorithm: 'HS256'
	})

	res.cookie('token', refreshToken, {
	  httpOnly: true,
	  secure: false,
      sameSite: 'lax',
	  maxAge: 7 * 24 * 60 * 60 * 1000
	});


	const accessToken = jwt.sign(payload, JWT_SECRET, {
	  expiresIn: '1h',
	  algorithm: 'HS256'
	})

	return res.status(200).json({message: "Authentication successful!", token: accessToken});

  } catch (error) {
	return res.status(500).json({error:"Server login error"})
  }
}

export async function register(req,res){
  try {
	const { username, email, password } = req.body;


	if (!username || !email || !password) {
	  return res.status(400).json({ error: "All fields are required" });
	}

	const exist = users.find(u => u.email === email)
	if (exist) return res.status(409).json({error:"account already exists"})

	const saltRounds = 10;
	const hashedPassword = await bcrypt.hash(password, saltRounds)

	users.push({username, email, password: hashedPassword})

	const payload = {username, email}


	const refreshToken = jwt.sign(payload, REFRESH_TOKEN_SECRET, {
	  expiresIn: '7d',
	  algorithm: 'HS256'
	})

	res.cookie('token', refreshToken, {
	  httpOnly: true,
      secure: false,
      sameSite: 'lax',
	  maxAge: 7 * 24 * 60 * 60 * 1000
	});

	const accessToken = jwt.sign(payload, JWT_SECRET, {
	  expiresIn: '3s',
	  algorithm: 'HS256'
	})

	return res.status(201).json({message:"registration successful", token: accessToken})

  } catch (error) {
	return res.status(500).json({error:`Server registration error ${error}`})
  }
}


export async function refresh(req, res){
  try {
    const refreshToken = req.cookies.token
    if(!refreshToken) return res.status(401).json({error: "Access denied. No refresh token provided."})
    
    const decodedPayload = jwt.verify(refreshToken, REFRESH_TOKEN_SECRET)

    const payload = { 
        username: decodedPayload.username, 
        email: decodedPayload.email 
    };
    const accessToken = jwt.sign(payload, JWT_SECRET, {
	  expiresIn: '1h',
	  algorithm: 'HS256'
	})
    // should i make a new refresh token?
	return res.status(200).json({message:"refresh successful", token: accessToken})

  } catch (error) {

    res.clearCookie('token', {
      httpOnly: true,
      secure: false,
      sameSite: 'lax'
    });
    console.log(error)
	return res.status(401).json({error:"Unauthorized. Session expired."})
  }
}


export async function logout(req, res){
    try {
        res.clearCookie('token', {
            httpOnly: true,
            secure: true
        });

        res.status(200).json({message: "Logged out successfully"})
    } catch (error) {
        res.status(500).json({ error: "Server logout error" })        
    }
}