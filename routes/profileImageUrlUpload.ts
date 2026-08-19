/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import dns from 'node:dns'
import net from 'node:net'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

export function isPrivateOrLoopbackIP (ip: string): boolean {
  const ipType = net.isIP(ip)
  if (ipType === 4) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some(isNaN)) {
      return true
    }
    const [p0, p1, p2, p3] = parts
    // Loopback: 127.0.0.0/8
    if (p0 === 127) return true
    // Private: 10.0.0.0/8
    if (p0 === 10) return true
    // Private: 172.16.0.0/12
    if (p0 === 172 && p1 >= 16 && p1 <= 31) return true
    // Private: 192.168.0.0/16
    if (p0 === 192 && p1 === 168) return true
    // Link-local: 169.254.0.0/16
    if (p0 === 169 && p1 === 254) return true
    // Wildcard / current network: 0.0.0.0/8
    if (p0 === 0) return true
    // Multicast: 224.0.0.0/4
    if (p0 >= 224 && p0 <= 239) return true
    // Broadcast: 255.255.255.255
    if (p0 === 255) return true
    return false
  } else if (ipType === 6) {
    const normalized = ip.toLowerCase().trim()
    if (normalized === '::1' || normalized === '0:0:0:0:0:0:0:1') return true
    if (normalized === '::' || normalized === '0:0:0:0:0:0:0:0') return true
    // Unique local / Private: fc00::/7
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true
    // Link-local: fe80::/10
    if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) return true
    // Multicast: ff00::/8
    if (normalized.startsWith('ff')) return true
    return false
  }
  return true
}

export async function validateUrlForSsrf (urlStr: string): Promise<void> {
  let parsedUrl: URL
  try {
    parsedUrl = new URL(urlStr)
  } catch (err) {
    throw new Error('Invalid URL format')
  }

  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new Error('Only HTTP and HTTPS protocols are allowed')
  }

  let hostname = parsedUrl.hostname.toLowerCase()
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    hostname = hostname.slice(1, -1)
  }

  // Quick check on common local hostnames
  if (hostname === 'localhost' || hostname.endsWith('.local')) {
    throw new Error('Access to local resources is forbidden')
  }

  // Check if hostname is an IP address directly
  if (net.isIP(hostname)) {
    if (isPrivateOrLoopbackIP(hostname)) {
      throw new Error('Access to private/local network address is forbidden')
    }
    return // No need to do DNS lookup for a valid non-private IP
  }

  // Resolve hostname to check IPs
  try {
    const addresses = await dns.promises.lookup(hostname, { all: true })
    for (const { address } of addresses) {
      if (isPrivateOrLoopbackIP(address)) {
        throw new Error('Access to private/local network address is forbidden')
      }
    }
  } catch (err: any) {
    if (err.message && err.message.includes('forbidden')) {
      throw err
    }
    // If resolution fails, let's also block it to be safe.
    throw new Error('Failed to resolve hostname: ' + hostname)
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          await validateUrlForSsrf(url)
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
