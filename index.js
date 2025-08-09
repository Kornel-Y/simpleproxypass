const express = require("express");
const httpProxy = require("http-proxy");
const dotenv = require("dotenv");

dotenv.config();

const app = express();
const router = express.Router();

const proxy = httpProxy.createProxyServer();

const visitCount = {}; // { ip: { count, lastVisit } }
const blacklist = {}; // { ip: expiryTimestamp }

const BAN_DAYS = 5;
const COOLDOWN_MS = 60 * 60 * 1000;
const countedPaths = ["/"];

function blacklistIP(ip) {
  const expiry = Date.now() + BAN_DAYS * 24 * 60 * 60 * 1000;
  blacklist[ip] = expiry;
}

const blacklistMiddleware = (req, res, next) => {
  const userIP = req.ip;
  const now = Date.now();

  for (let ip in blacklist) {
    if (blacklist[ip] < now) {
      delete blacklist[ip];
    }
  }

  if (blacklist[userIP] && blacklist[userIP] > now) {
    return res.status(403).send("Your IP has been blocked for 5 days.");
  }

  if (countedPaths.includes(req.path)) {
    if (!visitCount[userIP]) {
      visitCount[userIP] = { count: 0, lastVisit: now };
    } else {
      if (now - visitCount[userIP].lastVisit > COOLDOWN_MS) {
        visitCount[userIP].count = 0;
      }
    }

    visitCount[userIP].count += 1;
    visitCount[userIP].lastVisit = now;

    if (visitCount[userIP].count === 3) {
      return res.send(
        "You have visited 3 times within 1 hour. Limit is 10 before a ban."
      );
    }

    if (visitCount[userIP].count >= 10) {
      blacklistIP(userIP);
      console.log(`IP ${userIP} has been blacklisted for ${BAN_DAYS} days.`);
      return res
        .status(403)
        .send(`Too many requests. You have been blocked for ${BAN_DAYS}`);
    }
  }

  next();
};
const blacklistIPManual = (req, res, next) => {
  const ipToBlock = req.query.ip;
  const env = process.env.BLACKLIST_IP || "";
  const extractedIPs = env.split(" ");
  if (extractedIPs.includes(ipToBlock)) {
    return res.status(403).send();
  }
  next();
};
const proxyDest = (req, res) => {
  proxy.web(req, res, {
    target: process.env.PROXY_PASS_URL || "http://localhost:3000",
    secure: true,
    headers: {
      "X-Real-IP": req.ip,
      "X-Forwarded-For": req.ip,
      "X-Forwarded-Host": req.hostname,
    },
  });
};

router.use(proxyDest);
app.use(blacklistIPManual);
app.use(blacklistMiddleware);
app.use(router);

app.listen(process.env.PORT || 8080, () => {
  console.log(
    `Proxy server is running on port ${
      process.env.PORT || 8080
    } and forwarding requests to ${
      process.env.PROXY_PASS_URL || "http://localhost:3000"
    }`
  );
});
