import React, { useState } from 'react'

function UserProfile({ user }) {
  const [customHtml, setCustomHtml] = useState('')

  return (
    <div>
      {/* Vulnerable: dangerouslySetInnerHTML with user input */}
      <div dangerouslySetInnerHTML={{ __html: user.bio }} />

      {/* Also vulnerable: dangerouslySetInnerHTML with state from user input */}
      <div dangerouslySetInnerHTML={{ __html: customHtml }} />

      {/* Safe: dangerouslySetInnerHTML with sanitized/trusted content */}
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(user.bio) }} />
    </div>
  )
}

function Comment({ content }) {
  return (
    <div>
      {/* Vulnerable: dangerouslySetInnerHTML with props */}
      <div dangerouslySetInnerHTML={{ __html: content }} />
    </div>
  )
}

export default function App() {
  return (
    <div>
      <UserProfile user={{ bio: '<script>steal()</script>' }} />
      <Comment content={window.location.hash.slice(1)} />
    </div>
  )
}