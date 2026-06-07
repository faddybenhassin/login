import jwt from 'jsonwebtoken'

export default function authenticateToken(req, res, next){
  try {
    const authHeader = req.headers['authorization'];
    
    const token = authHeader && authHeader.split(' ')[1];
  
    if(!token) return res.status(401).json({error: "access denied!"})

    const decodedPayload = jwt.verify(token, process.env.JWT_SECRET)
    
    req.user = { 
        username: decodedPayload.username, 
        email: decodedPayload.email 
    };;
    next();
  } catch (error) {
    if(error.name === 'TokenExpiredError'){
      return res.status(401).json({ error: 'Token expired. Please refresh.' });
    }
    console.log('why am i getting 403?', error)
    return res.status(403).json({ error: 'Authentication failed' });
  }
}