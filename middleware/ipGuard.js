const ipGuard = (req, res, next) => {
  // Extract IP and handle IPv6-mapped IPv4 addresses
  let clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
  if (clientIp.includes('::ffff:')) {
    clientIp = clientIp.split(':').pop();
  }

  const isOffice = 
    clientIp === '::1' || 
    clientIp === '127.0.0.1' || 
    clientIp.startsWith('192.168.') || 
    clientIp.startsWith('10.');

  console.log(`Connection attempt from: ${clientIp} - Access: ${isOffice ? 'Granted' : 'Denied'}`);

  if (!isOffice) {
    return res.status(403).json({ error: `Access restricted. Your IP: ${clientIp}` });
  }
  next();
};

export default ipGuard;