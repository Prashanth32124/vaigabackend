require('dotenv').config()

const express  = require('express')
const cors     = require('cors')
const bcrypt   = require('bcrypt')
const jwt      = require('jsonwebtoken')
const mongoose = require('mongoose')

const app = express()

app.use(cors())
app.use(express.json())

/* ─────────────────────────────────────────────
   MongoDB Connection
───────────────────────────────────────────── */

mongoose.connect(process.env.MONGO_URI, {

  useNewUrlParser: true,
  useUnifiedTopology: true

})
.then(() => {

  console.log('✅ MongoDB Connected')

})
.catch(err => {

  console.log('Mongo Error:', err)

})

/* ─────────────────────────────────────────────
   Schemas
───────────────────────────────────────────── */

const UserSchema = new mongoose.Schema({

  name: String,

  email: {

    type: String,
    unique: true

  },

  password: String

}, {

  timestamps: true

})

const ChatSchema = new mongoose.Schema({

  userId: {

    type: mongoose.Schema.Types.ObjectId,
    ref: 'User'

  },

  title: String,

  messages: [

    {

      role: String,
      text: String

    }

  ]

}, {

  timestamps: true

})

const User = mongoose.model('User', UserSchema)

const Chat = mongoose.model('Chat', ChatSchema)

/* ─────────────────────────────────────────────
   Signup
───────────────────────────────────────────── */

app.post('/api/signup', async (req, res) => {

  try {

    const {

      name,
      email,
      password

    } = req.body

    const existingUser = await User.findOne({

      email

    })

    if (existingUser) {

      return res.status(400).json({

        error: 'User already exists'

      })

    }

    const hashedPassword = await bcrypt.hash(

      password,
      10

    )

    const user = await User.create({

      name,
      email,
      password: hashedPassword

    })

    const token = jwt.sign(

      {

        id: user._id

      },

      process.env.JWT_SECRET

    )

    res.json({

      token,

      user: {

        _id: user._id,
        name: user.name,
        email: user.email

      }

    })

  } catch (err) {

    console.log(err)

    res.status(500).json({

      error: 'Signup failed'

    })

  }

})

/* ─────────────────────────────────────────────
   Login
───────────────────────────────────────────── */

app.post('/api/login', async (req, res) => {

  try {

    const {

      email,
      password

    } = req.body

    const user = await User.findOne({

      email

    })

    if (!user) {

      return res.status(400).json({

        error: 'Invalid email'

      })

    }

    const validPassword = await bcrypt.compare(

      password,
      user.password

    )

    if (!validPassword) {

      return res.status(400).json({

        error: 'Invalid password'

      })

    }

    const token = jwt.sign(

      {

        id: user._id

      },

      process.env.JWT_SECRET

    )

    res.json({

      token,

      user: {

        _id: user._id,
        name: user.name,
        email: user.email

      }

    })

  } catch (err) {

    console.log(err)

    res.status(500).json({

      error: 'Login failed'

    })

  }

})

/* ─────────────────────────────────────────────
   Save Chat
───────────────────────────────────────────── */

app.post('/api/chat/save', async (req, res) => {

  try {

    const {

      userId,
      title,
      messages

    } = req.body

    const chat = await Chat.create({

      userId,
      title,
      messages

    })

    res.json(chat)

  } catch (err) {

    console.log(err)

    res.status(500).json({

      error: 'Chat save failed'

    })

  }

})

/* ─────────────────────────────────────────────
   Get Chats
───────────────────────────────────────────── */

app.get('/api/chat/:userId', async (req, res) => {

  try {

    const chats = await Chat.find({

      userId: req.params.userId

    }).sort({

      createdAt: -1

    })

    res.json(chats)

  } catch (err) {

    console.log(err)

    res.status(500).json({

      error: 'Failed to load chats'

    })

  }

})

/* ─────────────────────────────────────────────
   Delete Chat
───────────────────────────────────────────── */

app.delete('/api/chat/:id', async (req, res) => {

  try {

    await Chat.findByIdAndDelete(

      req.params.id

    )

    res.json({

      success: true

    })

  } catch (err) {

    console.log(err)

    res.status(500).json({

      error: 'Delete failed'

    })

  }

})
app.get('/api/chat', async (req, res) => {

  try {

    const chats = await Chat.find()
      .sort({ createdAt: -1 })

    res.json(chats)

  } catch (err) {

    res.status(500).json({
      error: 'Failed to load chats'
    })

  }

})
app.put('/api/chat/:id', async (req, res) => {

  try {

    const updated = await Chat.findByIdAndUpdate(

      req.params.id,

      req.body,

      {

        new: true

      }

    )

    res.json(updated)

  } catch (err) {

    console.log(err)

    res.status(500).json({

      error: 'Update failed'

    })

  }

})
/* ─────────────────────────────────────────────
   Server
───────────────────────────────────────────── */

const PORT = process.env.PORT || 5000

app.listen(PORT, () => {

  console.log(`🚀 Server running on ${PORT}`)

})