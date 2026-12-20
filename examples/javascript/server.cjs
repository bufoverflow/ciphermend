const { createHash } = require('node:crypto')

exports.contentId = bytes => createHash('sha256').update(bytes).digest('hex')
