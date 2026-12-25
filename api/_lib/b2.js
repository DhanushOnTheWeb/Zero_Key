import {
  DeleteObjectsCommand,
  ListObjectsV2Command,
  GetObjectCommand,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';

let cachedClient = null;
let cachedBucket = null;

function getConfig() {
  const rawEndpoint = (process.env.B2_ENDPOINT || '').trim();
  const bucket = (process.env.B2_BUCKET || '').trim();
  const keyId = (process.env.B2_KEY_ID || '').trim();
  const appKey = (process.env.B2_APP_KEY || '').trim();

  if (!rawEndpoint || !bucket || !keyId || !appKey) {
    throw new Error('Missing Backblaze B2 environment variables');
  }

  const endpoint = rawEndpoint.startsWith('http://') || rawEndpoint.startsWith('https://')
    ? rawEndpoint
    : `https://${rawEndpoint}`;

  let region = (process.env.B2_REGION || '').trim();
  if (!region) {
    const m = endpoint.match(/s3\.([a-z0-9-]+)\.backblazeb2\.com/i);
    region = m ? m[1] : 'us-east-1';
  }

  return { endpoint, region, bucket, keyId, appKey };
}

export function getB2() {
  if (!cachedClient) {
    const cfg = getConfig();
    cachedBucket = cfg.bucket;
    cachedClient = new S3Client({
      endpoint: cfg.endpoint,
      region: cfg.region,
      forcePathStyle: true,
      credentials: {
        accessKeyId: cfg.keyId,
        secretAccessKey: cfg.appKey,
      },
      // Prevent AWS SDK v3 from injecting checksum query params that break browser PUTs on B2
      requestChecksumCalculation: 'WHEN_REQUIRED',
      responseChecksumValidation: 'WHEN_REQUIRED',
    });
  }
  return { client: cachedClient, bucket: cachedBucket };
}

export function vaultPrefix(vaultId) {
  return `vaults/${vaultId}/`;
}

export function filePrefix(vaultId, fileId) {
  return `vaults/${vaultId}/${fileId}/`;
}

export function chunkKey(vaultId, fileId, index) {
  const padded = String(index).padStart(6, '0');
  return `vaults/${vaultId}/${fileId}/${padded}.chk`;
}

export async function signPutChunk(vaultId, fileId, index, expiresIn = 3600) {
  const { client, bucket } = getB2();
  const cmd = new PutObjectCommand({
    Bucket: bucket,
    Key: chunkKey(vaultId, fileId, index),
    ContentType: 'application/octet-stream',
  });
  return getSignedUrl(client, cmd, { expiresIn });
}

export async function signGetChunk(vaultId, fileId, index, expiresIn = 3600) {
  const { client, bucket } = getB2();
  const cmd = new GetObjectCommand({
    Bucket: bucket,
    Key: chunkKey(vaultId, fileId, index),
  });
  return getSignedUrl(client, cmd, { expiresIn });
}

export async function listPrefix(prefix) {
  const { client, bucket } = getB2();
  const objects = [];
  let continuationToken = undefined;

  do {
    const resp = await client.send(
      new ListObjectsV2Command({
        Bucket: bucket,
        Prefix: prefix,
        ContinuationToken: continuationToken,
      })
    );
    for (const obj of resp.Contents || []) {
      objects.push({ Key: obj.Key, Size: obj.Size || 0 });
    }
    continuationToken = resp.IsTruncated ? resp.NextContinuationToken : undefined;
  } while (continuationToken);

  return objects;
}

export async function deletePrefix(prefix) {
  const { client, bucket } = getB2();
  const objects = await listPrefix(prefix);
  if (!objects.length) return 0;

  let deleted = 0;
  for (let i = 0; i < objects.length; i += 1000) {
    const batch = objects.slice(i, i + 1000).map((o) => ({ Key: o.Key }));
    await client.send(
      new DeleteObjectsCommand({
        Bucket: bucket,
        Delete: { Objects: batch, Quiet: true },
      })
    );
    deleted += batch.length;
  }
  return deleted;
}
