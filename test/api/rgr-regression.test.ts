import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import crypto from 'node:crypto'
import request from 'supertest'
import jwt from 'jsonwebtoken'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import * as security from '../../lib/insecurity'
import { UserModel } from '../../models/user'
import { FeedbackModel } from '../../models/feedback'

const json = { 'content-type': 'application/json' }

let app: Express
let jim: { token: string, bid: number }
let jimId: number

before(async () => {
  const result = await createTestApp()
  app = result.app
  jim = await login(app, { email: 'jim@juice-sh.op', password: 'ncc-1701' })
  const user = await UserModel.findOne({ where: { email: 'jim@juice-sh.op' } })
  jimId = user!.id
}, { timeout: 60000 })

void describe('RGR V1: SQL injection in login (CWE-89)', () => {
  void it('rejects a login whose email terminates the SQL statement', async () => {
    const res = await request(app).post('/rest/user/login').set(json)
      .send({ email: "admin@juice-sh.op'--", password: 'anything' })
    assert.equal(res.status, 401)
  })

  void it('rejects a tautology in the email field', async () => {
    const res = await request(app).post('/rest/user/login').set(json)
      .send({ email: "' OR 1=1--", password: 'anything' })
    assert.equal(res.status, 401)
  })

  void it('still accepts valid credentials', async () => {
    const res = await request(app).post('/rest/user/login').set(json)
      .send({ email: 'jim@juice-sh.op', password: 'ncc-1701' })
    assert.equal(res.status, 200)
  })
})

void describe('RGR V2: hard-coded JWT signing key (CWE-321)', () => {
  void it('keeps no PEM private key in the source code', () => {
    const source = fs.readFileSync('lib/insecurity.ts', 'utf8')
    assert.ok(!/BEGIN (RSA )?PRIVATE KEY/.test(source))
  })

  void it('does not verify with the public key committed to the repository', () => {
    const committed = fs.readFileSync('encryptionkeys/jwt.pub', 'utf8')
    assert.notEqual(security.publicKey.trim(), committed.trim())
  })

  void it('rejects a token signed by a key the server does not own', async () => {
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
    const forged = jwt.sign({ data: { id: 1, email: 'admin@juice-sh.op', role: 'admin' } },
      privateKey.export({ type: 'pkcs1', format: 'pem' }), { algorithm: 'RS256' })
    const res = await request(app).get('/rest/user/authentication-details')
      .set({ Authorization: 'Bearer ' + forged })
    assert.equal(res.status, 401)
  })

  void it('still accepts tokens issued by the server', async () => {
    const res = await request(app).get('/rest/user/authentication-details')
      .set({ Authorization: 'Bearer ' + jim.token })
    assert.equal(res.status, 200)
  })
})

void describe('RGR V3: role assignment on registration (CWE-915)', () => {
  void it('ignores a client-supplied admin role', async () => {
    const res = await request(app).post('/api/Users').set(json).send({
      email: 'rgr.mass.assignment@juice-sh.op',
      password: 'Rgr-Passw0rd!',
      passwordRepeat: 'Rgr-Passw0rd!',
      role: 'admin'
    })
    assert.equal(res.status, 201)
    assert.equal(res.body.data.role, 'customer')
    const stored = await UserModel.findOne({ where: { email: 'rgr.mass.assignment@juice-sh.op' } })
    assert.equal(stored!.role, 'customer')
  })
})

void describe('RGR V4: password change without current password (CWE-620)', () => {
  async function freshSession (email: string) {
    await register(app, { email, password: 'Rgr-Original1' })
    return await login(app, { email, password: 'Rgr-Original1' })
  }

  void it('refuses to change the password when current is omitted', async () => {
    const session = await freshSession('rgr.pw.omitted@juice-sh.op')
    const res = await request(app)
      .get('/rest/user/change-password?new=Rgr-Changed1&repeat=Rgr-Changed1')
      .set({ Authorization: 'Bearer ' + session.token })
    assert.equal(res.status, 401)
    await login(app, { email: 'rgr.pw.omitted@juice-sh.op', password: 'Rgr-Original1' })
  })

  void it('refuses a wrong current password', async () => {
    const session = await freshSession('rgr.pw.wrong@juice-sh.op')
    const res = await request(app)
      .get('/rest/user/change-password?current=wrong&new=Rgr-Changed1&repeat=Rgr-Changed1')
      .set({ Authorization: 'Bearer ' + session.token })
    assert.equal(res.status, 401)
  })

  void it('changes the password when the current one is correct', async () => {
    const session = await freshSession('rgr.pw.ok@juice-sh.op')
    const res = await request(app)
      .get('/rest/user/change-password?current=Rgr-Original1&new=Rgr-Changed1&repeat=Rgr-Changed1')
      .set({ Authorization: 'Bearer ' + session.token })
    assert.equal(res.status, 200)
  })
})

void describe('RGR V5: basket IDOR (CWE-639)', () => {
  void it('forbids reading a basket of another user', async () => {
    const foreign = jim.bid === 1 ? 3 : 1
    const res = await request(app).get(`/rest/basket/${foreign}`)
      .set({ Authorization: 'Bearer ' + jim.token })
    assert.equal(res.status, 403)
  })

  void it('forbids placing an order from a basket of another user', async () => {
    const foreign = jim.bid === 1 ? 3 : 1
    const res = await request(app).post(`/rest/basket/${foreign}/checkout`)
      .set({ Authorization: 'Bearer ' + jim.token, ...json })
    assert.equal(res.status, 403)
  })

  void it('places an order from the own basket', async () => {
    const res = await request(app).post(`/rest/basket/${jim.bid}/checkout`)
      .set({ Authorization: 'Bearer ' + jim.token, ...json })
    assert.equal(res.status, 200)
    assert.ok(res.body.orderConfirmation !== undefined)
  })

  void it('allows reading the own basket', async () => {
    const res = await request(app).get(`/rest/basket/${jim.bid}`)
      .set({ Authorization: 'Bearer ' + jim.token })
    assert.equal(res.status, 200)
    assert.equal(res.body.data.id, jim.bid)
  })
})

void describe('RGR V6: forged feedback author (CWE-639)', () => {
  async function postFeedback (body: Record<string, unknown>, headers: Record<string, string> = {}) {
    const captcha = await request(app).get('/rest/captcha')
    return await request(app).post('/api/Feedbacks').set({ ...json, ...headers })
      .send({ ...body, captchaId: captcha.body.captchaId, captcha: captcha.body.answer })
  }

  void it('binds feedback to the authenticated user, not to the UserId in the body', async () => {
    const res = await postFeedback({ comment: 'rgr-forged-auth', rating: 1, UserId: 1 },
      { Authorization: 'Bearer ' + jim.token })
    assert.equal(res.status, 201)
    const stored = await FeedbackModel.findByPk(res.body.data.id)
    assert.equal(stored!.UserId, jimId)
  })

  void it('stores anonymous feedback without an author even if UserId is sent', async () => {
    const res = await postFeedback({ comment: 'rgr-forged-anon', rating: 1, UserId: 1 })
    assert.equal(res.status, 201)
    const stored = await FeedbackModel.findByPk(res.body.data.id)
    assert.equal(stored!.UserId ?? null, null)
  })
})
