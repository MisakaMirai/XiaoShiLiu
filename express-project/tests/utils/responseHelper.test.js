const test = require('node:test')
const assert = require('node:assert/strict')

const {
  success,
  error,
  handleError,
  validateRequired,
  validateIds
} = require('../../utils/responseHelper')
const { HTTP_STATUS, RESPONSE_CODES } = require('../../constants')

function createRes() {
  return {
    statusCode: null,
    body: null,
    status(code) {
      this.statusCode = code
      return this
    },
    json(payload) {
      this.body = payload
      return this
    }
  }
}

function silenceConsoleError() {
  const original = console.error
  console.error = () => {}
  return () => {
    console.error = original
  }
}

test('success 默认返回 200 且 data 为 null', () => {
  const res = createRes()
  success(res)

  assert.equal(res.statusCode, HTTP_STATUS.OK)
  assert.deepEqual(res.body, { code: RESPONSE_CODES.SUCCESS, message: '操作成功', data: null })
})

test('success 会携带非 null 的 data（包括 false/0）并支持自定义消息与 code', () => {
  const res = createRes()
  success(res, { id: 1 }, '创建成功', 201)

  assert.equal(res.statusCode, HTTP_STATUS.OK)
  assert.deepEqual(res.body, { code: 201, message: '创建成功', data: { id: 1 } })

  const falsy = createRes()
  success(falsy, false)
  assert.equal(falsy.body.data, false)

  const zero = createRes()
  success(zero, 0)
  assert.equal(zero.body.data, 0)
})

test('success 的 httpStatus 可显式指定，默认仍为 200', () => {
  const created = createRes()
  success(created, { id: 1 }, '创建成功', 201, HTTP_STATUS.CREATED)

  assert.equal(created.statusCode, HTTP_STATUS.CREATED)
  assert.deepEqual(created.body, { code: 201, message: '创建成功', data: { id: 1 } })

  const plain = createRes()
  success(plain, { id: 2 }, '创建成功', 201)

  assert.equal(plain.statusCode, HTTP_STATUS.OK)
  assert.equal(plain.body.code, 201)
})

test('error 的 code 与 httpStatus 成对传入', () => {
  const validation = createRes()
  error(validation, '参数错误', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST)
  assert.equal(validation.statusCode, 400)
  assert.deepEqual(validation.body, { code: 400, message: '参数错误', data: null })

  const notFound = createRes()
  error(notFound, '资源不存在', RESPONSE_CODES.NOT_FOUND, HTTP_STATUS.NOT_FOUND)
  assert.equal(notFound.statusCode, 404)
  assert.equal(notFound.body.code, 404)

  // 业务码与 HTTP 状态码各自独立传入，不再由 code 推导
  const business = createRes()
  error(business, '业务校验失败', 1001, HTTP_STATUS.BAD_REQUEST)
  assert.equal(business.statusCode, 400)
  assert.deepEqual(business.body, { code: 1001, message: '业务校验失败', data: null })

  const auth = createRes()
  error(auth, '认证失败', 1001, HTTP_STATUS.UNAUTHORIZED)
  assert.equal(auth.statusCode, 401)
  assert.deepEqual(auth.body, { code: 1001, message: '认证失败', data: null })
})

test('error 默认返回 500 与默认文案', () => {
  const res = createRes()
  error(res)

  assert.equal(res.statusCode, 500)
  assert.deepEqual(res.body, { code: RESPONSE_CODES.ERROR, message: '操作失败', data: null })
})

test('handleError 将常见数据库约束错误映射成对应 4xx', () => {
  const restore = silenceConsoleError()
  try {
    const duplicate = createRes()
    handleError(Object.assign(new Error('dup'), { code: 'ER_DUP_ENTRY' }), duplicate, '创建用户')
    assert.equal(duplicate.statusCode, 409)
    assert.deepEqual(duplicate.body, {
      code: RESPONSE_CODES.CONFLICT,
      message: '数据已存在，请检查唯一性约束',
      data: null
    })

    const foreignKey = createRes()
    handleError(Object.assign(new Error('fk'), { code: 'ER_NO_REFERENCED_ROW_2' }), foreignKey)
    assert.equal(foreignKey.statusCode, 400)
    assert.deepEqual(foreignKey.body, {
      code: RESPONSE_CODES.VALIDATION_ERROR,
      message: '关联数据不存在',
      data: null
    })

    const wrongValue = createRes()
    handleError(Object.assign(new Error('bad'), { code: 'ER_TRUNCATED_WRONG_VALUE_FOR_FIELD' }), wrongValue)
    assert.equal(wrongValue.statusCode, 400)
    assert.deepEqual(wrongValue.body, {
      code: RESPONSE_CODES.VALIDATION_ERROR,
      message: '数据格式错误',
      data: null
    })

    const referenced = createRes()
    handleError(Object.assign(new Error('fk delete'), { code: 'ER_ROW_IS_REFERENCED_2' }), referenced, '删除标签')
    assert.equal(referenced.statusCode, 409)
    assert.deepEqual(referenced.body, {
      code: RESPONSE_CODES.CONFLICT,
      message: '数据已被关联引用，无法删除',
      data: null
    })

    const tooLong = createRes()
    handleError(Object.assign(new Error('long'), { code: 'ER_DATA_TOO_LONG' }), tooLong)
    assert.equal(tooLong.statusCode, 400)
    assert.deepEqual(tooLong.body, {
      code: RESPONSE_CODES.VALIDATION_ERROR,
      message: '数据长度超出限制',
      data: null
    })

    const deadlock = createRes()
    handleError(Object.assign(new Error('lock'), { code: 'ER_LOCK_DEADLOCK' }), deadlock)
    assert.equal(deadlock.statusCode, 409)
    assert.deepEqual(deadlock.body, {
      code: RESPONSE_CODES.CONFLICT,
      message: '数据并发冲突，请重试',
      data: null
    })
  } finally {
    restore()
  }
})

test('handleError 对未知异常隐藏内部错误细节', () => {
  const restore = silenceConsoleError()
  try {
    const res = createRes()
    handleError(new Error('数据库连接串泄露风险'), res, '查询')
    assert.equal(res.statusCode, 500)
    assert.deepEqual(res.body, {
      code: RESPONSE_CODES.ERROR,
      message: '服务器内部错误',
      data: null
    })
  } finally {
    restore()
  }
})

test('validateRequired 收集 undefined/null/空字符串字段', () => {
  assert.deepEqual(validateRequired({ a: 1, b: 'x' }, ['a', 'b']), { isValid: true })
  assert.deepEqual(validateRequired({ a: 0, b: false }, ['a', 'b']), { isValid: true })

  const missing = validateRequired({ a: '', b: null }, ['a', 'b', 'c'])
  assert.equal(missing.isValid, false)
  assert.equal(missing.message, '缺少必填字段: a, b, c')
})

test('validateIds 校验非空数字 ID 数组', () => {
  assert.deepEqual(validateIds([1, '2', '30']), { isValid: true })

  for (const value of [undefined, null, [], '1,2', 3]) {
    const result = validateIds(value)
    assert.equal(result.isValid, false)
    assert.equal(result.message, '请提供要操作的ID列表')
  }

  const custom = validateIds([1, 0, -2, 'abc', 1.5], '笔记ID')
  assert.equal(custom.isValid, false)
  assert.equal(custom.message, '无效的笔记ID: 0, -2, abc, 1.5')
})
