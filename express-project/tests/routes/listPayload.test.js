const test = require('node:test')
const assert = require('node:assert/strict')
const request = require('supertest')

const app = require('../../app')
const { pool } = require('../../config/config')
const { generateAccessToken } = require('../../utils/jwt')

const originalExecute = pool.execute
const originalQuery = pool.query
const originalLog = console.log
const originalError = console.error

const USER = { id: 7, user_id: 'alice', nickname: '小石榴', avatar: null, is_active: 1 }
const USER_TOKEN = generateAccessToken({ userId: USER.id })
const ADMIN_TOKEN = generateAccessToken({ type: 'admin', adminId: 1 })

test.beforeEach(() => {
  console.log = () => {}
  console.error = () => {}
})

test.afterEach(() => {
  pool.execute = originalExecute
  pool.query = originalQuery
  console.log = originalLog
  console.error = originalError
})

/**
 * 列表接口的通用数据库替身：认证查询返回固定用户/管理员与会话，
 * COUNT 查询返回 0，其余查询返回空结果集。
 * 列表契约测试只关心响应形状，不关心具体行数据。
 */
function installEmptyPool() {
  pool.execute = async (sql) => {
    if (/FROM users WHERE id = \? AND is_active = 1/.test(sql)) return [[USER]]
    if (/FROM users WHERE user_id = \?/.test(sql)) return [[{ id: USER.id }]]
    if (/FROM admin WHERE id = \?/.test(sql)) return [[{ id: 1, username: 'root' }]]
    if (/FROM user_sessions/.test(sql)) return [[{ id: 1 }]]
    if (/FROM admin_sessions/.test(sql)) return [[{ id: 1 }]]
    // 详情/存在性校验：返回一条公开状态的行，让列表分支继续执行
    if (/SELECT id, status, user_id FROM posts WHERE id = \?/.test(sql)) return [[{ id: 100, status: 0, user_id: 9 }]]
    if (/SELECT p\.status, p\.user_id FROM comments c JOIN posts p/.test(sql)) return [[{ status: 0, user_id: USER.id }]]
    if (/comment_count as total/.test(sql)) return [[{ total: 0 }]]
    const count = sql.match(/COUNT\([^)]*\)\s+AS\s+(\w+)/i)
    if (count) return [[{ [count[1]]: 0 }]]
    if (/COUNT\(/i.test(sql)) return [[{ total: 0, count: 0 }]]
    return [[]]
  }
  pool.query = async () => [[]]
}

/** 统一断言：data 是 { list: [], pagination: {page, limit, total, pages} }，且不再出现旧的领域键 */
function assertListEnvelope(body, { legacyKeys = [] } = {}) {
  assert.equal(body.code, 200)
  assert.ok(body.data && typeof body.data === 'object', 'data 应是对象')
  assert.ok(Array.isArray(body.data.list), 'data.list 应是数组')
  assert.ok(body.data.pagination && typeof body.data.pagination === 'object', 'data.pagination 应存在')
  for (const field of ['page', 'limit', 'total']) {
    assert.equal(typeof body.data.pagination[field], 'number', `pagination.${field} 应是数字`)
  }
  assert.equal(typeof body.data.pagination.pages, 'number', 'pagination.pages 应是数字')
  assert.equal('totalPages' in body.data.pagination, false, 'pagination 不应再有旧键 totalPages')
  for (const key of legacyKeys) {
    assert.equal(key in body.data, false, `data 不应再有旧键 ${key}`)
  }
}

test('GET /api/posts 返回 { list, pagination }', async () => {
  installEmptyPool()
  const res = await request(app).get('/api/posts').query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['posts'] })
})

test('GET /api/posts/:id/comments 返回 { list, pagination }', async () => {
  installEmptyPool()
  const res = await request(app).get('/api/posts/100/comments').query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['comments'] })
})

test('GET /api/comments/:id/replies 返回 { list, pagination }', async () => {
  installEmptyPool()
  const res = await request(app).get('/api/comments/5/replies').query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['comments', 'replies'] })
})

test('GET /api/users 返回 { list, pagination }', async () => {
  installEmptyPool()
  const res = await request(app).get('/api/users').query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['users'] })
})

test('GET /api/users/:id/posts 与 /following 均返回 list', async () => {
  installEmptyPool()
  const posts = await request(app).get('/api/users/7/posts').query({ page: 1, limit: 10 })
  assert.equal(posts.status, 200)
  assertListEnvelope(posts.body, { legacyKeys: ['posts'] })

  const following = await request(app).get('/api/users/7/following').query({ page: 1, limit: 10 })
  assert.equal(following.status, 200)
  assertListEnvelope(following.body, { legacyKeys: ['following', 'users'] })
})

test('GET /api/notifications/comments 返回 { list, pagination }', async () => {
  installEmptyPool()
  const res = await request(app)
    .get('/api/notifications/comments')
    .set('Authorization', `Bearer ${USER_TOKEN}`)
    .query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['notifications'] })
})

test('GET /api/search?type=posts 把列表放在 data.posts.list', async () => {
  installEmptyPool()
  const res = await request(app).get('/api/search').query({ keyword: '小石榴', type: 'posts', page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assert.equal(res.body.code, 200)
  assert.ok(res.body.data.posts, 'data.posts 应存在')
  assert.ok(Array.isArray(res.body.data.posts.list), 'data.posts.list 应是数组')
  assert.ok(res.body.data.posts.pagination, 'data.posts.pagination 应存在')
  assert.equal('data' in res.body.data.posts, false, 'data.posts 不应再有旧键 data')
})

test('GET /api/search?type=all 把列表放在 data.list', async () => {
  installEmptyPool()
  const res = await request(app).get('/api/search').query({ keyword: '小石榴', type: 'all', page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assert.equal(res.body.code, 200)
  assertListEnvelope(res.body, { legacyKeys: ['data'] })
})

test('GET /api/admin/comments 返回 { list, pagination }', async () => {
  installEmptyPool()
  const res = await request(app)
    .get('/api/admin/comments')
    .set('Authorization', `Bearer ${ADMIN_TOKEN}`)
    .query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['data', 'comments'] })
})

test('GET /api/admin/categories 返回 { list, pagination }', async () => {
  installEmptyPool()
  const res = await request(app)
    .get('/api/admin/categories')
    .set('Authorization', `Bearer ${ADMIN_TOKEN}`)
    .query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['data', 'items', 'categories'] })
})

test('GET /api/admin/tags 与 /api/admin/admins 返回 { list, pagination }', async () => {
  for (const path of ['/api/admin/tags', '/api/admin/admins']) {
    installEmptyPool()
    const res = await request(app)
      .get(path)
      .set('Authorization', `Bearer ${ADMIN_TOKEN}`)
      .query({ page: 1, limit: 10 })

    assert.equal(res.status, 200, `${path} 应返回 200`)
    assertListEnvelope(res.body, { legacyKeys: ['data', 'items'] })
  }
})

test('GET /api/admin/verification-audit 返回 { list, pagination }', async () => {
  installEmptyPool()
  // 该路由的 getList 走 pool.query：数据查询返回空行集，COUNT 返回 0
  pool.query = async (sql) => (/COUNT\(/i.test(sql) ? [[{ total: 0 }]] : [[]])

  const res = await request(app)
    .get('/api/admin/verification-audit')
    .set('Authorization', `Bearer ${ADMIN_TOKEN}`)
    .query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['data', 'total'] })
})

test('GET /api/users/:id/followers 与 /mutual-follows 返回 { list, pagination }', async () => {
  installEmptyPool()

  const followers = await request(app).get('/api/users/7/followers').query({ page: 1, limit: 10 })
  assert.equal(followers.status, 200)
  assertListEnvelope(followers.body, { legacyKeys: ['users', 'followers', 'data'] })

  const mutual = await request(app).get('/api/users/7/mutual-follows').query({ page: 1, limit: 10 })
  assert.equal(mutual.status, 200)
  assertListEnvelope(mutual.body, { legacyKeys: ['mutualFollows', 'users', 'data'] })
})

test('GET /api/users/:id/likes 返回 { list, pagination }', async () => {
  installEmptyPool()
  const res = await request(app).get('/api/users/7/likes').query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['posts', 'likes', 'data'] })
})

test('GET /api/posts/following 返回 { list, pagination }', async () => {
  installEmptyPool()
  const res = await request(app)
    .get('/api/posts/following')
    .set('Authorization', `Bearer ${USER_TOKEN}`)
    .query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['posts'] })
})

test('GET /api/posts/drafts 返回 { list, pagination }', async () => {
  installEmptyPool()
  const res = await request(app)
    .get('/api/posts/drafts')
    .set('Authorization', `Bearer ${USER_TOKEN}`)
    .query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['posts'] })
})

test('GET /api/notifications 的 likes/follows/collections 均返回 { list, pagination }', async () => {
  for (const path of ['/api/notifications/likes', '/api/notifications/follows', '/api/notifications/collections']) {
    installEmptyPool()
    const res = await request(app)
      .get(path)
      .set('Authorization', `Bearer ${USER_TOKEN}`)
      .query({ page: 1, limit: 10 })

    assert.equal(res.status, 200, `${path} 应返回 200`)
    assertListEnvelope(res.body, { legacyKeys: ['notifications'] })
  }
})

test('GET /api/notifications 返回 { list, pagination, unread }', async () => {
  installEmptyPool()
  const res = await request(app)
    .get('/api/notifications')
    .set('Authorization', `Bearer ${USER_TOKEN}`)
    .query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['notifications'] })
  assert.equal(typeof res.body.data.unread, 'number', 'data.unread 应是数字')
})

test('GET /api/admin/reports 返回 { list, pagination }', async () => {
  installEmptyPool()
  const res = await request(app)
    .get('/api/admin/reports')
    .set('Authorization', `Bearer ${ADMIN_TOKEN}`)
    .query({ page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assertListEnvelope(res.body, { legacyKeys: ['reports', 'data'] })
})

test('GET /api/search?type=users 把列表放在 data.users.list', async () => {
  installEmptyPool()
  const res = await request(app)
    .get('/api/search')
    .query({ keyword: '小石榴', type: 'users', page: 1, limit: 10 })

  assert.equal(res.status, 200)
  assert.equal(res.body.code, 200)
  assert.ok(res.body.data.users, 'data.users 应存在')
  assert.ok(Array.isArray(res.body.data.users.list), 'data.users.list 应是数组')
  assert.ok(res.body.data.users.pagination, 'data.users.pagination 应存在')
  assert.equal('data' in res.body.data.users, false, 'data.users 不应再有旧键 data')
})
