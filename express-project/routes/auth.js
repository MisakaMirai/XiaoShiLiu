const express = require('express');
const router = express.Router();
const { HTTP_STATUS, RESPONSE_CODES, ERROR_MESSAGES } = require('../constants');
const { pool, email: emailConfig, rateLimit: { loginLock } } = require('../config/config');
const { generateAccessToken, generateRefreshToken, verifyToken, getTokenTtlSeconds } = require('../utils/jwt');
const { authenticateToken } = require('../middleware/auth');
const { getIPLocation, getRealIP } = require('../utils/ipLocation');
const { sendEmailCode } = require('../utils/email');
const svgCaptcha = require('svg-captcha');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { success, error } = require('../utils/responseHelper')

function isValidEmail(email) {
  if (typeof email !== 'string') return false;
  if (email.length < 3 || email.length > 320) return false;
  if (/\s/.test(email)) return false;

  const atIndex = email.indexOf('@');
  if (atIndex <= 0 || atIndex !== email.lastIndexOf('@')) return false;

  const local = email.slice(0, atIndex);
  const domain = email.slice(atIndex + 1);
  if (local.length < 1 || local.length > 64) return false;
  if (domain.length < 1 || domain.length > 255) return false;
  if (!domain.includes('.')) return false;
  if (domain.startsWith('.') || domain.endsWith('.')) return false;
  if (domain.includes('..')) return false;

  for (let i = 0; i < local.length; i++) {
    const c = local.charCodeAt(i);
    const isAlphaNum = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    const isAllowedSymbol = "!#$%&'*+/=?^_`{|}~.-".includes(local[i]);
    if (!isAlphaNum && !isAllowedSymbol) return false;
  }

  for (let i = 0; i < domain.length; i++) {
    const c = domain.charCodeAt(i);
    const isAlphaNum = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    const isAllowedSymbol = domain[i] === '-' || domain[i] === '.';
    if (!isAlphaNum && !isAllowedSymbol) return false;
  }

  return true;
}

// 存储验证码的临时对象
const captchaStore = new Map();
// 存储邮箱验证码的临时对象
const emailCodeStore = new Map();
// 登录失败锁定（账号+IP 维度，15 分钟 5 次，防暴力破解）
// 必须带上来源 IP：只按账号计数时，匿名攻击者用错误密码尝试 5 次即可锁死他人的账号
const loginFailStore = new Map();

// 检查账号是否处于锁定状态
function isLoginLocked(key) {
  const record = loginFailStore.get(key);
  if (!record) return false;
  // 只读判定：未锁定（无 lockUntil）时必须保留失败计数，否则 count 永远累计不到阈值
  if (!record.lockUntil) return false;
  if (record.lockUntil > Date.now()) return true;
  // 锁定期已过，清掉记录让账号重新计数
  loginFailStore.delete(key);
  return false;
}

// 记录一次登录失败，达到阈值后锁定账号
function recordLoginFail(key) {
  const now = Date.now();
  const record = loginFailStore.get(key) || {};
  const count = (record.count || 0) + 1;
  if (count >= loginLock.maxFailures) {
    loginFailStore.set(key, { count: 0, lockUntil: now + loginLock.windowMs });
  } else {
    loginFailStore.set(key, { count, updatedAt: now });
  }
  // 惰性清理过期记录，防止 Map 无界增长
  for (const [k, v] of loginFailStore.entries()) {
    const expired = v.lockUntil && v.lockUntil < now;
    const stale = !v.lockUntil && now - (v.updatedAt || 0) > loginLock.windowMs;
    if (expired || stale) loginFailStore.delete(k);
  }
}

// 登录成功时清除失败记录
function clearLoginLock(key) {
  loginFailStore.delete(key);
}

function lockedResponse(res) {
  return error(res, '登录失败次数过多，请15分钟后再试', RESPONSE_CODES.TOO_MANY_REQUESTS, HTTP_STATUS.TOO_MANY_REQUESTS);
}

// 获取邮件功能配置状态
router.get('/email-config', (req, res) => {
  success(res, {
    emailEnabled: emailConfig.enabled
  }, 'success');
});

// 生成验证码
router.get('/captcha', (req, res) => {
  try {
    // 字体文件路径
    const fontDir = path.join(__dirname, '..', 'fonts');

    // 自动读取字体文件夹中的所有.ttf文件
    let fontFiles = [];
    if (fs.existsSync(fontDir)) {
      fontFiles = fs.readdirSync(fontDir).filter(file => file.endsWith('.ttf'));
    }

    // 如果有字体文件，随机选择一个加载
    if (fontFiles.length > 0) {
      const randomFont = fontFiles[Math.floor(Math.random() * fontFiles.length)];
      const fontPath = path.join(fontDir, randomFont);
      svgCaptcha.loadFont(fontPath);
    }

    const captcha = svgCaptcha.create({
      size: 4, // 验证码长度
      ignoreChars: '0o1ilcIC', // 排除容易混淆的字符
      noise: 4, // 干扰线条数
      color: true, // 彩色验证码
      fontSize: 40,
      background: `#${Math.floor(Math.random() * 16777215).toString(16)}`, // 随机颜色
    });

    // 生成唯一的captchaId
    const captchaId = Date.now() + Math.random().toString(36).substr(2, 9);

    // 存储验证码（半分钟过期）
    captchaStore.set(captchaId, {
      text: captcha.text, // 保持原始大小写
      expires: Date.now() + 30 * 1000 // 半分钟过期
    });

    // 清理过期的验证码
    for (const [key, value] of captchaStore.entries()) {
      if (Date.now() > value.expires) {
        captchaStore.delete(key);
      }
    }

    success(res, {
      captchaId,
      captchaSvg: captcha.data
    }, '验证码生成成功');
  } catch (err) {
    console.error('生成验证码失败:', err);
    error(res, ERROR_MESSAGES.INTERNAL_SERVER_ERROR, RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 检查用户ID是否已存在
router.get('/check-user-id', async (req, res) => {
  try {
    const { user_id } = req.query; // 前端传过来的小石榴号
    if (!user_id) {
      return error(res, '请输入小石榴号', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }
    // 查数据库是否已有该ID
    const [existingUser] = await pool.execute(
      'SELECT id FROM users WHERE user_id = ?',
      [user_id.toString()]
    );
    // 存在返回false，不存在返回true（供前端判断是否可继续）
    success(res, { isUnique: existingUser.length === 0 }, existingUser.length > 0 ? '小石榴号已存在' : '小石榴号可用');
  } catch (err) {
    console.error('检查用户ID失败:', err);
    error(res, ERROR_MESSAGES.INTERNAL_SERVER_ERROR, RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 发送邮箱验证码
router.post('/send-email-code', async (req, res) => {
  try {
    // 检查邮件功能是否启用
    if (!emailConfig.enabled) {
      return error(res, '邮件功能未启用', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    const { email } = req.body;

    if (!email) {
      return error(res, '请输入邮箱地址', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 验证邮箱格式
    if (!isValidEmail(email)) {
      return error(res, '邮箱格式不正确', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 检查邮箱是否已被注册
    const [existingUser] = await pool.execute(
      'SELECT id FROM users WHERE email = ?',
      [email]
    );

    if (existingUser.length > 0) {
      return error(res, '该邮箱已被注册', RESPONSE_CODES.CONFLICT, HTTP_STATUS.CONFLICT);
    }

    // 生成6位随机验证码
    const code = crypto.randomInt(100000, 1000000).toString();

    // 发送验证码到邮箱
    await sendEmailCode(email, code);

    // 存储验证码（10分钟过期）
    const expires = Date.now() + 10 * 60 * 1000;
    emailCodeStore.set(email, {
      code,
      expires
    });

    // 清理过期的验证码
    for (const [key, value] of emailCodeStore.entries()) {
      if (Date.now() > value.expires) {
        emailCodeStore.delete(key);
      }
    }

    success(res, null, '验证码发送成功，请查收邮箱');

  } catch (err) {
    console.error('发送邮箱验证码失败:', err);
    error(res, '验证码发送失败，请稍后重试', RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 绑定邮箱
router.post('/bind-email', authenticateToken, async (req, res) => {
  try {
    // 检查邮件功能是否启用
    if (!emailConfig.enabled) {
      return error(res, '邮件功能未启用', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    const { email, emailCode } = req.body;
    const userId = req.user.id;

    if (!email || !emailCode) {
      return error(res, '请输入邮箱和验证码', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 验证邮箱格式
    if (!isValidEmail(email)) {
      return error(res, '邮箱格式不正确', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 检查邮箱是否已被其他用户使用
    const [existingUser] = await pool.execute(
      'SELECT id FROM users WHERE email = ? AND id != ?',
      [email, userId.toString()]
    );

    if (existingUser.length > 0) {
      return error(res, '该邮箱已被其他用户绑定', RESPONSE_CODES.CONFLICT, HTTP_STATUS.CONFLICT);
    }

    // 验证邮箱验证码
    const storedEmailCode = emailCodeStore.get(email);
    if (!storedEmailCode) {
      return error(res, '邮箱验证码已过期或不存在', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    if (Date.now() > storedEmailCode.expires) {
      emailCodeStore.delete(email);
      return error(res, '邮箱验证码已过期', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    if (emailCode !== storedEmailCode.code) {
      return error(res, '邮箱验证码错误', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 验证码验证成功，删除已使用的验证码
    emailCodeStore.delete(email);

    // 更新用户邮箱
    await pool.execute(
      'UPDATE users SET email = ? WHERE id = ?',
      [email, userId.toString()]
    );

    console.log(`用户绑定邮箱成功 - 用户ID: ${userId}, 邮箱: ${email}`);

    success(res, { email }, '邮箱绑定成功');

  } catch (err) {
    console.error('绑定邮箱失败:', err);
    error(res, '绑定邮箱失败，请稍后重试', RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 发送找回密码验证码
router.post('/send-reset-code', async (req, res) => {
  try {
    // 检查邮件功能是否启用
    if (!emailConfig.enabled) {
      return error(res, '邮件功能未启用', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    const { email } = req.body;

    if (!email) {
      return error(res, '请输入邮箱地址', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 验证邮箱格式
    if (!isValidEmail(email)) {
      return error(res, '邮箱格式不正确', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 检查邮箱是否已注册
    const [existingUser] = await pool.execute(
      'SELECT id, user_id FROM users WHERE email = ?',
      [email]
    );

    if (existingUser.length === 0) {
      return error(res, '该邮箱未绑定任何账号', RESPONSE_CODES.NOT_FOUND, HTTP_STATUS.NOT_FOUND);
    }

    // 生成6位随机验证码
    const code = crypto.randomInt(100000, 1000000).toString();

    // 发送验证码到邮箱
    await sendEmailCode(email, code);

    // 存储验证码（10分钟过期）
    const expires = Date.now() + 10 * 60 * 1000;
    emailCodeStore.set(`reset_${email}`, {
      code,
      expires,
      userId: existingUser[0].id
    });

    // 清理过期的验证码
    for (const [key, value] of emailCodeStore.entries()) {
      if (Date.now() > value.expires) {
        emailCodeStore.delete(key);
      }
    }

    success(res, {
      user_id: existingUser[0].user_id
    }, '验证码发送成功，请查收邮箱');

  } catch (err) {
    console.error('发送找回密码验证码失败:', err);
    error(res, '验证码发送失败，请稍后重试', RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 验证找回密码验证码
router.post('/verify-reset-code', async (req, res) => {
  try {
    // 检查邮件功能是否启用
    if (!emailConfig.enabled) {
      return error(res, '邮件功能未启用', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    const { email, emailCode } = req.body;

    if (!email || !emailCode) {
      return error(res, '缺少必要参数', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 验证邮箱验证码
    const storedData = emailCodeStore.get(`reset_${email}`);
    if (!storedData) {
      return error(res, '验证码已过期，请重新获取', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    if (Date.now() > storedData.expires) {
      emailCodeStore.delete(`reset_${email}`);
      return error(res, '验证码已过期，请重新获取', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    if (storedData.code !== emailCode) {
      return error(res, '验证码错误', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    success(res, null, '验证码验证成功');

  } catch (err) {
    console.error('验证找回密码验证码失败:', err);
    error(res, '验证失败，请稍后重试', RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 重置密码
router.post('/reset-password', async (req, res) => {
  try {
    // 检查邮件功能是否启用
    if (!emailConfig.enabled) {
      return error(res, '邮件功能未启用', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    const { email, emailCode, newPassword } = req.body;

    if (!email || !emailCode || !newPassword) {
      return error(res, '缺少必要参数', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 验证密码长度
    if (newPassword.length < 6 || newPassword.length > 20) {
      return error(res, '密码长度必须在6-20位之间', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 验证邮箱验证码
    const storedData = emailCodeStore.get(`reset_${email}`);
    if (!storedData) {
      return error(res, '验证码已过期，请重新获取', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    if (Date.now() > storedData.expires) {
      emailCodeStore.delete(`reset_${email}`);
      return error(res, '验证码已过期，请重新获取', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    if (storedData.code !== emailCode) {
      return error(res, '验证码错误', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 先吊销该账号的全部会话，再更新密码：重置密码属于高风险操作，旧令牌必须立即失效
    await pool.execute(
      'UPDATE user_sessions SET is_active = 0 WHERE user_id = ?',
      [storedData.userId.toString()]
    );

    // 更新密码
    await pool.execute(
      'UPDATE users SET password = SHA2(?, 256) WHERE id = ?',
      [newPassword, storedData.userId.toString()]
    );

    // 删除已使用的验证码
    emailCodeStore.delete(`reset_${email}`);

    console.log(`用户重置密码成功 - 邮箱: ${email}`);

    success(res, null, '密码重置成功，请使用新密码登录');

  } catch (err) {
    console.error('重置密码失败:', err);
    error(res, '重置密码失败，请稍后重试', RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 解除邮箱绑定
router.delete('/unbind-email', authenticateToken, async (req, res) => {
  try {
    // 检查邮件功能是否启用
    if (!emailConfig.enabled) {
      return error(res, '邮件功能未启用', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    const userId = req.user.id;

    // 检查用户是否已绑定邮箱
    const [userRows] = await pool.execute(
      'SELECT email FROM users WHERE id = ?',
      [userId.toString()]
    );

    if (userRows.length === 0) {
      return error(res, '用户不存在', RESPONSE_CODES.NOT_FOUND, HTTP_STATUS.NOT_FOUND);
    }

    const currentEmail = userRows[0].email;
    if (!currentEmail || currentEmail.trim() === '') {
      return error(res, '您尚未绑定邮箱', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 解除邮箱绑定（将email设为空字符串）
    await pool.execute(
      'UPDATE users SET email = ? WHERE id = ?',
      ['', userId.toString()]
    );

    console.log(`用户解除邮箱绑定成功 - 用户ID: ${userId}, 原邮箱: ${currentEmail}`);

    success(res, null, '邮箱解绑成功');

  } catch (err) {
    console.error('解除邮箱绑定失败:', err);
    error(res, '解除邮箱绑定失败，请稍后重试', RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 用户注册
router.post('/register', async (req, res) => {
  try {
    const { user_id, nickname, password, captchaId, captchaText, email, emailCode } = req.body;

    // 根据邮件功能是否启用，决定必填参数
    const isEmailEnabled = emailConfig.enabled;

    if (isEmailEnabled) {
      // 邮件功能启用时，邮箱和邮箱验证码必填
      if (!user_id || !nickname || !password || !captchaId || !captchaText || !email || !emailCode) {
        return error(res, '缺少必要参数', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
      }
    } else {
      // 邮件功能未启用时，邮箱和邮箱验证码可选
      if (!user_id || !nickname || !password || !captchaId || !captchaText) {
        return error(res, '缺少必要参数', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
      }
    }

    // 检查用户ID是否已存在
    const [existingUser] = await pool.execute(
      'SELECT id FROM users WHERE user_id = ?',
      [user_id.toString()]
    );
    if (existingUser.length > 0) {
      return error(res, '用户ID已存在', RESPONSE_CODES.CONFLICT, HTTP_STATUS.CONFLICT);
    }

    // 验证验证码
    const storedCaptcha = captchaStore.get(captchaId);
    if (!storedCaptcha) {
      return error(res, '验证码已过期或不存在', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    if (Date.now() > storedCaptcha.expires) {
      captchaStore.delete(captchaId);
      return error(res, '验证码已过期', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    if (captchaText !== storedCaptcha.text) {
      return error(res, '验证码错误', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 验证码验证成功，删除已使用的验证码
    captchaStore.delete(captchaId);

    // 邮件功能启用时才验证邮箱
    if (isEmailEnabled) {
      // 验证邮箱格式
      if (!isValidEmail(email)) {
        return error(res, '邮箱格式不正确', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
      }

      // 验证邮箱验证码
      const storedEmailCode = emailCodeStore.get(email);
      if (!storedEmailCode) {
        return error(res, '邮箱验证码已过期或不存在', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
      }

      if (Date.now() > storedEmailCode.expires) {
        emailCodeStore.delete(email);
        return error(res, '邮箱验证码已过期', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
      }

      if (emailCode !== storedEmailCode.code) {
        return error(res, '邮箱验证码错误', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
      }

      // 邮箱验证码验证成功，删除已使用的验证码
      emailCodeStore.delete(email);
    }

    if (user_id.length < 3 || user_id.length > 15) {
      return error(res, '小石榴号长度必须在3-15位之间', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    if (!/^[a-zA-Z0-9_]+$/.test(user_id)) {
      return error(res, '小石榴号只能包含字母、数字和下划线', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    if (nickname.length > 10) {
      return error(res, '昵称长度必须少于10位', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    if (password.length < 6 || password.length > 20) {
      return error(res, '密码长度必须在6-20位之间', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 获取用户IP属地
    const userIP = getRealIP(req);
    let ipLocation;
    try {
      ipLocation = await getIPLocation(userIP);
    } catch (err) {
      ipLocation = '未知';
    }
    // 获取用户User-Agent
    const userAgent = req.headers['user-agent'] || '';
    // 默认头像使用空字符串，前端会使用本地默认头像
    const defaultAvatar = '';

    // 插入新用户（密码使用SHA2哈希加密）
    // 邮件功能未启用时，email字段存储空字符串
    const userEmail = isEmailEnabled ? email : '';
    const [result] = await pool.execute(
      'INSERT INTO users (user_id, nickname, password, email, avatar, bio, location, last_login_at) VALUES (?, ?, SHA2(?, 256), ?, ?, ?, ?, NOW())',
      [user_id, nickname, password, userEmail, defaultAvatar, '', ipLocation]
    );

    const userId = result.insertId;

    // 生成JWT令牌
    const accessToken = generateAccessToken({ userId, user_id });
    const refreshToken = generateRefreshToken({ userId, user_id });

    // 保存会话
    await pool.execute(
      'INSERT INTO user_sessions (user_id, token, refresh_token, expires_at, user_agent, is_active) VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND), ?, 1)',
      [userId.toString(), accessToken, refreshToken, getTokenTtlSeconds(refreshToken), userAgent]
    );

    // 获取完整用户信息
    const [userRows] = await pool.execute(
      'SELECT id, user_id, nickname, avatar, bio, location, follow_count, fans_count, like_count FROM users WHERE id = ?',
      [userId.toString()]
    );

    console.log(`用户注册成功 - 用户ID: ${userId}, 小石榴号: ${userRows[0].user_id}`);

    success(res, {
      user: userRows[0],
      tokens: {
        access_token: accessToken,
        refresh_token: refreshToken,
        expires_in: getTokenTtlSeconds(accessToken)
      }
    }, '注册成功');
  } catch (err) {
    console.error('用户注册失败:', err);
    error(res, ERROR_MESSAGES.INTERNAL_SERVER_ERROR, RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 用户登录
router.post('/login', async (req, res) => {
  try {
    const { user_id, password } = req.body;
    if (!user_id || !password) {
      return error(res, '缺少必要参数', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 锁定检查（账号+IP 维度，防暴力破解）
    // 按 IP 隔离：攻击者只能锁定自己 IP 对该账号的尝试，不会波及受害者本人所在 IP 的正常登录
    const loginLockKey = JSON.stringify(['user', String(user_id), getRealIP(req)]);
    if (isLoginLocked(loginLockKey)) {
      return lockedResponse(res);
    }

    // 查找用户
    const [userRows] = await pool.execute(
      `SELECT u.id, u.user_id, u.nickname, u.avatar, u.bio, u.location, u.follow_count, u.fans_count, u.like_count, u.is_active, u.gender, u.zodiac_sign, u.mbti, u.education, u.major, u.interests, COALESCE(uv.type, 0) as verified, uv.title as verified_title
       FROM users u
       LEFT JOIN user_verification uv ON u.id = uv.user_id AND uv.status = 1
       WHERE u.user_id = ?`,
      [user_id.toString()]
    );

    if (userRows.length === 0) {
      recordLoginFail(loginLockKey);
      return error(res, '用户不存在', RESPONSE_CODES.NOT_FOUND, HTTP_STATUS.NOT_FOUND);
    }

    const user = userRows[0];

    if (!user.is_active) {
      return error(res, '账户已被禁用', RESPONSE_CODES.FORBIDDEN, HTTP_STATUS.FORBIDDEN);
    }

    // 验证密码（哈希比较）
    const [passwordCheck] = await pool.execute(
      'SELECT 1 FROM users WHERE id = ? AND password = SHA2(?, 256)',
      [user.id.toString(), password]
    );

    if (passwordCheck.length === 0) {
      recordLoginFail(loginLockKey);
      return error(res, '密码错误', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 登录成功，清除失败记录
    clearLoginLock(loginLockKey);

    // 生成JWT令牌
    const accessToken = generateAccessToken({ userId: user.id, user_id: user.user_id });
    const refreshToken = generateRefreshToken({ userId: user.id, user_id: user.user_id });

    // 获取用户IP和User-Agent
    const userIP = getRealIP(req);
    const userAgent = req.headers['user-agent'] || '';

    // 获取IP地理位置并更新用户location和最后登录时间
    const ipLocation = await getIPLocation(userIP);
    await pool.execute(
      'UPDATE users SET location = ?, last_login_at = NOW() WHERE id = ?',
      [ipLocation, user.id.toString()]
    );

    // 清除旧会话并保存新会话
    await pool.execute('UPDATE user_sessions SET is_active = 0 WHERE user_id = ?', [user.id.toString()]);
    await pool.execute(
      'INSERT INTO user_sessions (user_id, token, refresh_token, expires_at, user_agent, is_active) VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND), ?, 1)',
      [user.id.toString(), accessToken, refreshToken, getTokenTtlSeconds(refreshToken), userAgent]
    );

    // 更新用户对象中的location字段
    user.location = ipLocation;

    // 移除密码字段
    delete user.password;

    // 处理interests字段（如果是JSON字符串则解析）
    if (user.interests) {
      try {
        user.interests = typeof user.interests === 'string'
          ? JSON.parse(user.interests)
          : user.interests;
      } catch (e) {
        user.interests = null;
      }
    }

    console.log(`用户登录成功 - 用户ID: ${user.id}, 小石榴号: ${user.user_id}`);

    success(res, {
      user,
      tokens: {
        access_token: accessToken,
        refresh_token: refreshToken,
        expires_in: getTokenTtlSeconds(accessToken)
      }
    }, '登录成功');
  } catch (err) {
    console.error('用户登录失败:', err);
    error(res, ERROR_MESSAGES.INTERNAL_SERVER_ERROR, RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 刷新令牌
router.post('/refresh', async (req, res) => {
  try {
    const { refresh_token } = req.body;

    if (!refresh_token) {
      return error(res, '缺少刷新令牌', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 验证刷新令牌
    const decoded = verifyToken(refresh_token);

    // 检查会话是否有效
    const [sessionRows] = await pool.execute(
      'SELECT id FROM user_sessions WHERE user_id = ? AND refresh_token = ? AND is_active = 1 AND expires_at > NOW()',
      [decoded.userId.toString(), refresh_token]
    );

    if (sessionRows.length === 0) {
      return error(res, '刷新令牌无效或已过期', RESPONSE_CODES.UNAUTHORIZED, HTTP_STATUS.UNAUTHORIZED);
    }

    // 生成新的令牌
    const newAccessToken = generateAccessToken({ userId: decoded.userId, user_id: decoded.user_id });
    const newRefreshToken = generateRefreshToken({ userId: decoded.userId, user_id: decoded.user_id });

    // 获取用户IP和User-Agent
    const userIP = getRealIP(req);
    const userAgent = req.headers['user-agent'] || '';

    // 获取IP地理位置并更新用户location
    const ipLocation = await getIPLocation(userIP);
    await pool.execute(
      'UPDATE users SET location = ? WHERE id = ?',
      [ipLocation, decoded.userId.toString()]
    );

    // 更新会话
    await pool.execute(
      'UPDATE user_sessions SET token = ?, refresh_token = ?, expires_at = DATE_ADD(NOW(), INTERVAL ? SECOND), user_agent = ? WHERE id = ?',
      [newAccessToken, newRefreshToken, getTokenTtlSeconds(newRefreshToken), userAgent, sessionRows[0].id.toString()]
    );

    success(res, {
      access_token: newAccessToken,
      refresh_token: newRefreshToken,
      expires_in: getTokenTtlSeconds(newAccessToken)
    }, '令牌刷新成功');
  } catch (err) {
    console.error('刷新令牌失败:', err);
    error(res, '刷新令牌无效', RESPONSE_CODES.UNAUTHORIZED, HTTP_STATUS.UNAUTHORIZED);
  }
});

// 退出登录
router.post('/logout', authenticateToken, async (req, res) => {
  try {
    const userId = req.user.id;
    const token = req.token;

    // 将当前会话设为无效
    await pool.execute(
      'UPDATE user_sessions SET is_active = 0 WHERE user_id = ? AND token = ?',
      [userId.toString(), token]
    );

    console.log(`用户退出成功 - 用户ID: ${userId}`);

    success(res, null, '退出成功');
  } catch (err) {
    console.error('退出登录失败:', err);
    error(res, ERROR_MESSAGES.INTERNAL_SERVER_ERROR, RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 获取当前用户信息
router.get('/me', authenticateToken, async (req, res) => {
  try {
    const userId = req.user.id;

    const [userRows] = await pool.execute(
      `SELECT u.id, u.user_id, u.nickname, u.avatar, u.bio, u.location, u.email, u.follow_count, u.fans_count, u.like_count, u.is_active, u.created_at, u.gender, u.zodiac_sign, u.mbti, u.education, u.major, u.interests, COALESCE(uv.type, 0) as verified, uv.title as verified_title
       FROM users u
       LEFT JOIN user_verification uv ON u.id = uv.user_id AND uv.status = 1
       WHERE u.id = ?`,
      [userId.toString()]
    );

    if (userRows.length === 0) {
      return error(res, '用户不存在', RESPONSE_CODES.NOT_FOUND, HTTP_STATUS.NOT_FOUND);
    }

    const user = userRows[0];

    // 处理interests字段（如果是JSON字符串则解析）
    if (user.interests) {
      try {
        user.interests = typeof user.interests === 'string'
          ? JSON.parse(user.interests)
          : user.interests;
      } catch (e) {
        user.interests = null;
      }
    }

    // 查询用户的封禁状态
    const [banResult] = await pool.execute(
      'SELECT reason, end_time, created_at FROM user_ban WHERE user_id = ? AND status IN (0, 3) ORDER BY created_at DESC LIMIT 1',
      [user.id.toString()]
    );

    // 添加封禁状态信息
    if (banResult.length > 0) {
      const ban = banResult[0];
      user.ban = {
        end_time: ban.end_time,
        reason: ban.reason,
        created_at: ban.created_at
      };
    } else {
      user.ban = null;
    }

    success(res, user, 'success');
  } catch (err) {
    console.error('获取用户信息失败:', err);
    error(res, ERROR_MESSAGES.INTERNAL_SERVER_ERROR, RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 管理员登录
router.post('/admin/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return error(res, '缺少必要参数', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 锁定检查（账号+IP 维度，防暴力破解）
    const adminLockKey = JSON.stringify(['admin', String(username), getRealIP(req)]);
    if (isLoginLocked(adminLockKey)) {
      return lockedResponse(res);
    }

    // 查找管理员
    const [adminRows] = await pool.execute(
      'SELECT id, username, password FROM admin WHERE username = ?',
      [username]
    );

    if (adminRows.length === 0) {
      recordLoginFail(adminLockKey);
      return error(res, '管理员账号不存在', RESPONSE_CODES.NOT_FOUND, HTTP_STATUS.NOT_FOUND);
    }

    const admin = adminRows[0];

    // 验证密码（哈希比较）
    const [passwordCheck] = await pool.execute(
      'SELECT 1 FROM admin WHERE id = ? AND password = SHA2(?, 256)',
      [admin.id.toString(), password]
    );

    if (passwordCheck.length === 0) {
      recordLoginFail(adminLockKey);
      return error(res, '密码错误', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 登录成功，清除失败记录
    clearLoginLock(adminLockKey);

    // 生成JWT令牌
    const accessToken = generateAccessToken({
      adminId: admin.id,
      username: admin.username,
      type: 'admin'
    });
    const refreshToken = generateRefreshToken({
      adminId: admin.id,
      username: admin.username,
      type: 'admin'
    });

    // 获取用户IP和User-Agent
    const userIP = getRealIP(req);
    const userAgent = req.headers['user-agent'] || '';

    // 清除旧会话并保存新会话
    await pool.execute('UPDATE admin_sessions SET is_active = 0 WHERE admin_id = ?', [admin.id.toString()]);
    await pool.execute(
      'INSERT INTO admin_sessions (admin_id, token, refresh_token, expires_at, user_agent, is_active) VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND), ?, 1)',
      [admin.id.toString(), accessToken, refreshToken, getTokenTtlSeconds(refreshToken), userAgent]
    );

    // 移除密码字段
    delete admin.password;

    success(res, {
      admin,
      tokens: {
        access_token: accessToken,
        refresh_token: refreshToken,
        expires_in: getTokenTtlSeconds(accessToken)
      }
    }, '登录成功');
  } catch (err) {
    console.error('管理员登录失败:', err);
    error(res, ERROR_MESSAGES.INTERNAL_SERVER_ERROR, RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 获取当前管理员信息
router.get('/admin/me', authenticateToken, async (req, res) => {
  try {
    // 检查是否为管理员token
    if (!req.user.type || req.user.type !== 'admin') {
      return error(res, '权限不足', RESPONSE_CODES.FORBIDDEN, HTTP_STATUS.FORBIDDEN);
    }

    const adminId = req.user.adminId;

    const [adminRows] = await pool.execute(
      'SELECT id, username FROM admin WHERE id = ?',
      [adminId.toString()]
    );

    if (adminRows.length === 0) {
      return error(res, '管理员不存在', RESPONSE_CODES.NOT_FOUND, HTTP_STATUS.NOT_FOUND);
    }

    success(res, adminRows[0], 'success');
  } catch (err) {
    console.error('获取管理员信息失败:', err);
    error(res, ERROR_MESSAGES.INTERNAL_SERVER_ERROR, RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});


// 管理员刷新令牌
router.post('/admin/refresh', async (req, res) => {
  try {
    const { refresh_token } = req.body;

    if (!refresh_token) {
      return error(res, '缺少刷新令牌', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 验证刷新令牌
    const decoded = verifyToken(refresh_token);

    // 检查是否为管理员令牌
    if (!decoded.type || decoded.type !== 'admin') {
      return error(res, '无效的刷新令牌', RESPONSE_CODES.UNAUTHORIZED, HTTP_STATUS.UNAUTHORIZED);
    }

    // 检查会话是否有效
    const [sessionRows] = await pool.execute(
      'SELECT id FROM admin_sessions WHERE admin_id = ? AND refresh_token = ? AND is_active = 1 AND expires_at > NOW()',
      [decoded.adminId.toString(), refresh_token]
    );

    if (sessionRows.length === 0) {
      return error(res, '刷新令牌无效或已过期', RESPONSE_CODES.UNAUTHORIZED, HTTP_STATUS.UNAUTHORIZED);
    }

    // 生成新的令牌
    const newAccessToken = generateAccessToken({
      adminId: decoded.adminId,
      username: decoded.username,
      type: 'admin'
    });
    const newRefreshToken = generateRefreshToken({
      adminId: decoded.adminId,
      username: decoded.username,
      type: 'admin'
    });

    // 获取用户IP和User-Agent
    const userAgent = req.headers['user-agent'] || '';

    // 更新会话
    await pool.execute(
      'UPDATE admin_sessions SET token = ?, refresh_token = ?, expires_at = DATE_ADD(NOW(), INTERVAL ? SECOND), user_agent = ? WHERE id = ?',
      [newAccessToken, newRefreshToken, getTokenTtlSeconds(newRefreshToken), userAgent, sessionRows[0].id.toString()]
    );

    success(res, {
      access_token: newAccessToken,
      refresh_token: newRefreshToken,
      expires_in: getTokenTtlSeconds(newAccessToken)
    }, '令牌刷新成功');
  } catch (err) {
    console.error('刷新令牌失败:', err);
    error(res, '刷新令牌无效', RESPONSE_CODES.UNAUTHORIZED, HTTP_STATUS.UNAUTHORIZED);
  }
});

// 管理员登出
router.post('/admin/logout', authenticateToken, async (req, res) => {
  try {
    // 检查是否为管理员token
    if (!req.user.type || req.user.type !== 'admin') {
      return error(res, '权限不足', RESPONSE_CODES.FORBIDDEN, HTTP_STATUS.FORBIDDEN);
    }

    const adminId = req.user.adminId || req.user.id;
    const token = req.token;

    // 注销会话
    await pool.execute(
      'UPDATE admin_sessions SET is_active = 0 WHERE admin_id = ? AND token = ?',
      [adminId.toString(), token]
    );

    success(res, null, '登出成功');
  } catch (err) {
    console.error('管理员登出失败:', err);
    error(res, ERROR_MESSAGES.INTERNAL_SERVER_ERROR, RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

module.exports = router;