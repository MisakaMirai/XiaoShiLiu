const express = require('express');
const router = express.Router();
const { HTTP_STATUS, RESPONSE_CODES } = require('../constants');
const multer = require('multer');
const { authenticateToken } = require('../middleware/auth');
const { uploadFile, uploadVideo } = require('../utils/uploadHelper');
const { parseSize } = require('../utils/fileHelpers');
const config = require('../config/config');
const { requireFeature } = require('../middleware/featureGuard');
const { success, error } = require('../utils/responseHelper')

// 配置 multer 内存存储（用于云端图床）
const storage = multer.memoryStorage();

// 文件过滤器 - 图片
const imageFileFilter = (req, file, cb) => {
  // 检查文件类型
  if (file.mimetype.startsWith('image/')) {
    cb(null, true);
  } else {
    cb(new Error('只允许上传图片文件'), false);
  }
};

// 文件过滤器 - 视频
const videoFileFilter = (req, file, cb) => {
  // 检查文件类型
  const allowedTypes = ['video/mp4', 'video/avi', 'video/mov', 'video/wmv', 'video/flv', 'video/webm'];
  if (allowedTypes.includes(file.mimetype)) {
    cb(null, true);
  } else {
    cb(new Error('只允许上传视频文件'), false);
  }
};

// 配置 multer - 图片
const upload = multer({
  storage: storage,
  fileFilter: imageFileFilter,
  limits: {
    fileSize: parseSize(config.upload.image.maxSize)
  }
});

// 配置 multer - 视频
// 混合文件过滤器（支持视频和图片）
const mixedFileFilter = (req, file, cb) => {
  if (file.fieldname === 'file') {
    // 视频文件验证
    if (file.mimetype.startsWith('video/')) {
      cb(null, true);
    } else {
      cb(new Error('只支持视频文件'), false);
    }
  } else if (file.fieldname === 'thumbnail') {
    // 缩略图文件验证
    if (file.mimetype.startsWith('image/')) {
      cb(null, true);
    } else {
      cb(new Error('缩略图只支持图片文件'), false);
    }
  } else {
    cb(new Error('不支持的文件字段'), false);
  }
};

const videoUpload = multer({
  storage: storage,
  fileFilter: mixedFileFilter, // 使用混合文件过滤器
  limits: {
    fileSize: parseSize(config.upload.video.maxSize) // 100MB 限制
  }
});

// 单图片上传到图床
router.post('/single', authenticateToken, requireFeature('userUpload'), upload.single('file'), async (req, res) => {
  try {
    if (!req.file) {
      return error(res, '没有上传文件', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    // 使用统一上传函数（根据配置选择策略）
    const result = await uploadFile(
      req.file.buffer,
      req.file.originalname,
      req.file.mimetype
    );

    if (result.success) {
      // 记录用户上传操作日志
      console.log(`单图片上传成功 - 用户ID: ${req.user.id}, 文件名: ${req.file.originalname}`);

      success(res, {
        originalname: req.file.originalname,
        size: req.file.size,
        url: result.url
      }, '上传成功');
    } else {
      error(res, result.message || '图床上传失败', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }
  } catch (err) {
    console.error('单图片上传失败:', err);
    error(res, '上传失败', RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 多图片上传到图床
router.post('/multiple', authenticateToken, requireFeature('userUpload'), upload.array('files', 9), async (req, res) => {
  try {
    if (!Array.isArray(req.files) || req.files.length === 0) {
      return error(res, '没有上传文件', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST)
    }

    const files = req.files;

    const uploadResults = [];
    const errors = [];

    for (const file of files) {
      const result = await uploadFile(
        file.buffer,
        file.originalname,
        file.mimetype
      );

      if (result.success) {
        uploadResults.push({
          originalname: file.originalname,
          size: file.size,
          url: result.url
        });
      } else {
        errors.push({ file: file.originalname, error: result.message });
      }
    }

    if (uploadResults.length === 0) {
      return error(res, '所有图片上传失败', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST)
    }

    // 记录用户上传操作日志
    console.log(`多图片上传成功 - 用户ID: ${req.user.id}, 文件数量: ${uploadResults.length}`);

    success(res, {
      uploaded: uploadResults,
      errors,
      total: files.length,
      successCount: uploadResults.length,
      errorCount: errors.length
    }, errors.length === 0 ? '所有图片上传成功' : `${uploadResults.length}张上传成功，${errors.length}张失败`);
  } catch (err) {
    console.error('多图片上传失败:', err);
    error(res, '上传失败', RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR)
  }
});

// 单视频上传到图床
router.post('/video', authenticateToken, requireFeature('userUpload'), requireFeature('videoUpload'), videoUpload.fields([
  { name: 'file', maxCount: 1 },
  { name: 'thumbnail', maxCount: 1 }
]), async (req, res) => {
  try {
    if (!req.files || !Array.isArray(req.files.file) || !req.files.file[0]) {
      return error(res, '没有上传视频文件', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    const videoFile = req.files.file[0];
    const thumbnailFile = Array.isArray(req.files.thumbnail) ? req.files.thumbnail[0] : null;

    console.log(`视频上传开始 - 用户ID: ${req.user.id}, 视频文件: ${videoFile.originalname}`);
    if (thumbnailFile) {
      console.log(`包含前端生成的缩略图: ${thumbnailFile.originalname}`);
    }

    // 上传视频文件
    const uploadResult = await uploadVideo(
      videoFile.buffer,
      videoFile.originalname,
      videoFile.mimetype
    );

    if (!uploadResult.success) {
      return error(res, uploadResult.message || '视频上传失败', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }

    let coverUrl = null;

    // 优先使用前端生成的缩略图
    if (thumbnailFile) {
      try {
        console.log('使用前端生成的缩略图');
        const thumbnailUploadResult = await uploadFile(
          thumbnailFile.buffer,
          thumbnailFile.originalname,
          thumbnailFile.mimetype
        );
        
        if (thumbnailUploadResult.success) {
          coverUrl = thumbnailUploadResult.url;
          console.log('前端缩略图上传成功:', coverUrl);
        } else {
          console.warn('前端缩略图上传失败:', thumbnailUploadResult.message);
        }
      } catch (err) {
        console.warn('前端缩略图处理失败:', err.message);
      }
    }


    // 记录用户上传操作日志
    console.log(`视频上传成功 - 用户ID: ${req.user.id}, 文件名: ${videoFile.originalname}, 缩略图: ${coverUrl ? '有' : '无'}`);

    success(res, {
      originalname: videoFile.originalname,
      size: videoFile.size,
      url: uploadResult.url,
      coverUrl: coverUrl
    }, '上传成功');
  } catch (err) {
    console.error('视频上传失败:', err);
    error(res, '上传失败', RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
  }
});

// 注意：使用云端图床后，文件删除由图床服务商管理

// 错误处理中间件
router.use((err, req, res, next) => {
  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      return error(res, `文件大小超过限制（图片：${config.upload.image.maxSize}，视频：${config.upload.video.maxSize}）`, RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }
    if (err.code === 'LIMIT_FILE_COUNT') {
      return error(res, '文件数量超过限制（9个）', RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
    }
  }

  if (err.message === '只允许上传图片文件' || err.message === '只允许上传视频文件') {
    return error(res, err.message, RESPONSE_CODES.VALIDATION_ERROR, HTTP_STATUS.BAD_REQUEST);
  }

  console.error('文件上传错误:', err);
  error(res, '文件上传失败', RESPONSE_CODES.ERROR, HTTP_STATUS.INTERNAL_SERVER_ERROR);
});

module.exports = router;