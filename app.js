import express from 'express';
import 'dotenv/config';
import cors from 'cors'
import authenticateToken from './middleware/authenticateToken.js';

import secretRouter from './routes/secret.js'
import authRouter from './routes/auth.js'
import cookieParser from 'cookie-parser';



const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(cookieParser());
app.use(express.static('public'));
// app.use(cors({
//   origin: 'http://127.0.0.1:5500', // Explicit origin, no trailing slash
//   credentials: true                // Allows cookies/headers
// }));

app.use('/secrets',authenticateToken , secretRouter);
app.use('/auth', authRouter);

// add refresh tokens

app.get('/', (req, res) => {
  res.send('Hello, World! Your Express app is running.');
});





app.listen(PORT, () => {
  console.log(`Server is running on http://localhost:${PORT}`);
});