/**
 * 通用响应处理工具
 */
const { HTTP_STATUS, RESPONSE_CODES } = require('../constants')

/**
 * 成功响应
 * @param {Object} res - Express响应对象
 * @param {*} data - 响应数据
 * @param {string} message - 响应消息
 * @param {number} code - 响应体 code
 * @param {number} httpStatus - HTTP 状态码，与 code 成对传入
 */
function success(res, data = null, message = '操作成功', code = RESPONSE_CODES.SUCCESS, httpStatus = HTTP_STATUS.OK) {
  res.status(httpStatus).json({
    code,
    message,
    data
  })
}

/**
 * 错误响应
 * @param {Object} res - Express响应对象
 * @param {string} message - 错误消息
 * @param {number} code - 响应体 code
 * @param {number} httpStatus - HTTP 状态码，与 code 成对传入
 * @param {*} data - 响应数据，默认 null
 */
function error(res, message = '操作失败', code = RESPONSE_CODES.ERROR, httpStatus = HTTP_STATUS.INTERNAL_SERVER_ERROR, data = null) {
  res.status(httpStatus).json({
    code,
    message,
    data
  })
}

/**
 * 通用错误处理
 * @param {Error} err - 错误对象
 * @param {Object} res - Express响应对象
 * @param {string} operation - 操作名称
 */
function handleError(err, res, operation = '操作') {
  // 完整错误只写日志，响应体不含内部信息
  console.error(`${operation}:`, err)

  // 数据库唯一约束错误
  if (err.code === 'ER_DUP_ENTRY') {
    return error(res, '数据已存在，请检查唯一性约束', RESPONSE_CODES.CONFLICT, HTTP_STATUS.CONFLICT)
  }

  // 外键约束错误
  if (err.code === 'ER_NO_REFERENCED_ROW' || err.code === 'ER_NO_REFERENCED_ROW_2') {
    return error(res, '关联数据不存在', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST)
  }

  // 记录被其它数据引用，无法删除
  if (err.code === 'ER_ROW_IS_REFERENCED' || err.code === 'ER_ROW_IS_REFERENCED_2') {
    return error(res, '数据已被关联引用，无法删除', RESPONSE_CODES.CONFLICT, HTTP_STATUS.CONFLICT)
  }

  // 数据格式错误
  if (err.code === 'ER_TRUNCATED_WRONG_VALUE_FOR_FIELD' || err.code === 'ER_TRUNCATED_WRONG_VALUE' || err.code === 'ER_WRONG_VALUE_FOR_TYPE') {
    return error(res, '数据格式错误', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST)
  }

  // 必填字段为空
  if (err.code === 'ER_BAD_NULL_ERROR') {
    return error(res, '必填字段不能为空', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST)
  }

  // 数据长度超限
  if (err.code === 'ER_DATA_TOO_LONG') {
    return error(res, '数据长度超出限制', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST)
  }

  // 并发写冲突，可重试
  if (err.code === 'ER_LOCK_DEADLOCK' || err.code === 'ER_LOCK_WAIT_TIMEOUT') {
    return error(res, '数据并发冲突，请重试', RESPONSE_CODES.CONFLICT, HTTP_STATUS.CONFLICT)
  }

  // 默认服务器错误
  return error(res, '服务器内部错误', RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR)
}

/**
 * 验证必填字段
 * @param {Object} data - 要验证的数据
 * @param {Array} requiredFields - 必填字段数组
 * @returns {Object} 验证结果 {isValid: boolean, message: string}
 */
function validateRequired(data, requiredFields) {
  const missingFields = []

  for (const field of requiredFields) {
    if (data[field] === undefined || data[field] === null || data[field] === '') {
      missingFields.push(field)
    }
  }

  if (missingFields.length > 0) {
    return {
      isValid: false,
      message: `缺少必填字段: ${missingFields.join(', ')}`
    }
  }

  return { isValid: true }
}

/**
 * 验证ID数组
 * @param {Array} ids - ID数组
 * @param {string} fieldName - 字段名称
 * @returns {Object} 验证结果
 */
function validateIds(ids, fieldName = 'ID') {
  if (!ids || !Array.isArray(ids) || ids.length === 0) {
    return {
      isValid: false,
      message: `请提供要操作的${fieldName}列表`
    }
  }

  // 验证所有ID都是有效的数字
  const invalidIds = ids.filter(id => !Number.isInteger(Number(id)) || Number(id) <= 0)
  if (invalidIds.length > 0) {
    return {
      isValid: false,
      message: `无效的${fieldName}: ${invalidIds.join(', ')}`
    }
  }

  return { isValid: true }
}

module.exports = {
  success,
  error,
  handleError,
  validateRequired,
  validateIds
}