const express = require('express')
const crypto = require('crypto')
const router = express.Router()
const { HTTP_STATUS, RESPONSE_CODES, ERROR_MESSAGES } = require('../constants')
const { pool, features } = require('../config/config')
const { authenticateToken } = require('../middleware/auth')
const { evaluateReport } = require('../services/aiAudit')
const { success, error } = require('../utils/responseHelper')

const REPORT_REASONS = ['广告营销', '色情低俗', '人身攻击', '侵权盗图', '其他']
const DAILY_REPORT_LIMIT = 20
const DETAIL_MAX_LENGTH = 500

// 目标类型：1-笔记 2-评论
async function getTargetSnapshot(type, id) {
  if (type === 1) {
    const [rows] = await pool.execute('SELECT user_id, title, content FROM posts WHERE id = ?', [String(id)])
    if (rows.length === 0) return null
    return {
      ownerId: rows[0].user_id,
      snapshot: `${rows[0].title || ''}\n${rows[0].content || ''}`
    }
  }
  const [rows] = await pool.execute('SELECT user_id, content FROM comments WHERE id = ?', [String(id)])
  if (rows.length === 0) return null
  return { ownerId: rows[0].user_id, snapshot: rows[0].content || '' }
}

// 发起举报
router.post('/', authenticateToken, async (req, res) => {
  try {
    const { target_type, target_id, reason, detail } = req.body
    const userId = req.user.id

    const type = parseInt(target_type)
    const targetId = parseInt(target_id)
    if (![1, 2].includes(type)) {
      return error(res, '无效的目标类型', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST)
    }
    if (!targetId || targetId <= 0) {
      return error(res, '无效的目标ID', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST)
    }
    if (!REPORT_REASONS.includes(reason)) {
      return error(res, '无效的举报原因', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST)
    }
    const cleanDetail = String(detail || '').replace(/<[^>]*>/g, '').trim().slice(0, DETAIL_MAX_LENGTH)

    const target = await getTargetSnapshot(type, targetId)
    if (!target) {
      return error(res, '举报目标不存在', RESPONSE_CODES.NOT_FOUND, HTTP_STATUS.NOT_FOUND)
    }
    if (String(target.ownerId) === String(userId)) {
      return error(res, '不能举报自己的内容', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST)
    }

    // 每日举报上限
    const [countRows] = await pool.execute(
      'SELECT COUNT(*) AS n FROM reports WHERE reporter_id = ? AND created_at >= CURDATE()',
      [String(userId)]
    )
    if (countRows[0].n >= DAILY_REPORT_LIMIT) {
      return error(res, `今日举报已达上限（${DAILY_REPORT_LIMIT}条），请明天再试`, RESPONSE_CODES.TOO_MANY_REQUESTS, HTTP_STATUS.TOO_MANY_REQUESTS)
    }

    const contentHash = crypto.createHash('md5').update(target.snapshot).digest('hex')

    try {
      const [result] = await pool.execute(
        'INSERT INTO reports (reporter_id, target_type, target_id, reason, detail, content_hash) VALUES (?, ?, ?, ?, ?, ?)',
        [String(userId), type, String(targetId), reason, cleanDetail || null, contentHash]
      )
      const reportId = result.insertId
      success(res, { id: reportId }, '举报已提交，我们会尽快处理')

      // 举报创建后异步预审，不阻塞提交；结果写 reports 摘要，审核页显示标签
      if (features.semanticModeration) {
        setImmediate(() => {
          evaluateReport(reportId).catch(error => {
            console.warn(`举报 #${reportId} AI 预审失败:`, error.message)
          })
        })
      }
      return
    } catch (err) {
      if (err.code === 'ER_DUP_ENTRY') {
        return success(res, { duplicate: true }, '你已举报过该内容')
      }
      throw err
    }
  } catch (err) {
    console.error('❌ 发起举报失败:', err)
    error(res, ERROR_MESSAGES.INTERNAL_SERVER_ERROR, RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR)
  }
})

module.exports = router