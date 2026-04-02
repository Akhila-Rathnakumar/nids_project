import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App.jsx'
import { initApiClient } from './api.js'
import './index.css'

initApiClient().finally(() => {
  ReactDOM.createRoot(document.getElementById('root')).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>,
  )
})
