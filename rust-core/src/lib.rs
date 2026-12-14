use jni::objects::{JByteBuffer, JIntArray, JObject};
use jni::sys::jint;
use jni::JNIEnv;

fn matches(data: &[u8], values: &[u8], masks: &[u8], pos: usize) -> bool {
    values.iter().zip(masks).enumerate().all(|(j, (&v, &m))| data[pos + j] & m == v)
}

/// Scan candidate starts in ascending order. SIMD loads stay inside the input slice.
fn scan(data: &[u8], values: &[u8], masks: &[u8], limit: usize) -> Vec<i32> {
    let mut hits = Vec::new();
    if values.is_empty() || values.len() != masks.len() || values.len() > data.len() || limit == 0 {
        return hits;
    }
    let end = data.len() - values.len() + 1;
    let mut pos = 0;
    #[cfg(target_arch = "aarch64")]
    {
        use std::arch::aarch64::*;
        // Prefer constrained bytes other than common padding; use two separate anchors.
        let mut anchors: Vec<usize> = (0..values.len()).filter(|&j| masks[j] != 0).collect();
        anchors.sort_by_key(|&j| (masks[j].count_ones(), values[j] != 0 && values[j] != 255));
        if let Some(&a) = anchors.last() {
            let b = anchors.iter().rev().nth(1).copied().unwrap_or(a);
            while end - pos >= 16 {
                let mut lanes = [0u8; 16];
                // Each lane represents a different candidate start, including the last
                // pattern byte in the final lane. The loop bound proves both loads valid.
                unsafe {
                    let aa = vceqq_u8(vandq_u8(vld1q_u8(data.as_ptr().add(pos + a)), vdupq_n_u8(masks[a])), vdupq_n_u8(values[a]));
                    let bb = vceqq_u8(vandq_u8(vld1q_u8(data.as_ptr().add(pos + b)), vdupq_n_u8(masks[b])), vdupq_n_u8(values[b]));
                    vst1q_u8(lanes.as_mut_ptr(), vandq_u8(aa, bb));
                }
                for (lane, &candidate) in lanes.iter().enumerate() {
                    if candidate != 0 && matches(data, values, masks, pos + lane) {
                        hits.push((pos + lane) as i32);
                        if hits.len() == limit { return hits; }
                    }
                }
                pos += 16;
            }
        }
    }
    while pos < end {
        if matches(data, values, masks, pos) {
            hits.push(pos as i32);
            if hits.len() == limit { break; }
        }
        pos += 1;
    }
    hits
}

/// One JNI call per chunk, never per byte or instruction. No direct buffer escapes.
#[no_mangle]
pub extern "system" fn Java_com_droidlens_app_NativeCore_scanChunk(
    mut env: JNIEnv,
    _this: JObject,
    input: JByteBuffer,
    length: jint,
    values: JIntArray,
    masks: JIntArray,
    output: JIntArray,
) -> jint {
    let result = (|| -> jni::errors::Result<jint> {
        let capacity = env.get_direct_buffer_capacity(&input)?;
        let n = env.get_array_length(&values)? as usize;
        let out_len = env.get_array_length(&output)? as usize;
        if length < 0 || length as usize > capacity || n == 0 || n > length as usize
            || env.get_array_length(&masks)? as usize != n { return Ok(-1); }
        let mut vals = vec![0i32; n];
        let mut bits = vec![0i32; n];
        env.get_int_array_region(&values, 0, &mut vals)?;
        env.get_int_array_region(&masks, 0, &mut bits)?;
        if vals.iter().zip(&bits).any(|(&v, &m)| !(0..=255).contains(&v) || !(0..=255).contains(&m) || v & m != v) { return Ok(-1); }
        let vals: Vec<u8> = vals.into_iter().map(|v| v as u8).collect();
        let bits: Vec<u8> = bits.into_iter().map(|v| v as u8).collect();
        let ptr = env.get_direct_buffer_address(&input)?;
        // Kotlin owns the direct buffer for this entire synchronous call.
        let data = unsafe { std::slice::from_raw_parts(ptr, length as usize) };
        let hits = scan(data, &vals, &bits, out_len);
        env.set_int_array_region(&output, 0, &hits)?;
        Ok(hits.len() as jint)
    })();
    match result {
        Ok(count) => count,
        Err(_) => {
            // Preserve pending JVM exceptions; Kotlin must not silently hide them.
            -1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundaries_overlap_nibbles_and_limits() {
        assert_eq!(scan(&[0xab, 0xab, 0xab], &[0xa0, 0x0b], &[0xf0, 0x0f], 9), vec![0, 1]);
        assert_eq!(scan(&[1; 32], &[0], &[0], 3), vec![0, 1, 2]);
        assert!(scan(&[1], &[1, 2], &[255, 255], 9).is_empty());
        assert!(scan(&[1], &[1], &[255], 0).is_empty());
    }

    #[test]
    fn randomized_against_scalar_oracle() {
        let mut seed = 42u32;
        for len in 1..160 {
            let data: Vec<u8> = (0..len).map(|_| {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                (seed >> 24) as u8
            }).collect();
            for width in 1..=len.min(24) {
                for mask in [0, 15, 240, 255] {
                    let masks = vec![mask; width];
                    let values: Vec<u8> = data[len-width..].iter().map(|v| v & mask).collect();
                    let expected: Vec<i32> = (0..=len-width).filter(|&p| matches(&data, &values, &masks, p)).take(7).map(|p| p as i32).collect();
                    assert_eq!(scan(&data, &values, &masks, 7), expected);
                }
            }
        }
    }
}
