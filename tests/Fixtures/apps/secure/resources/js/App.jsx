import React from 'react'
import DOMPurify from 'dompurify'

function UserProfile({ user }) {
  return (
    <div>
      {/* Safe: Using DOMPurify to sanitize before dangerouslySetInnerHTML */}
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(user.bio) }} />

      {/* Safe: Using regular React rendering (escaped by default) */}
      <div>{user.bio}</div>
    </div>
  )
}

function Comment({ content }) {
  return (
    <div>
      {/* Safe: Sanitized content */}
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(content) }} />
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