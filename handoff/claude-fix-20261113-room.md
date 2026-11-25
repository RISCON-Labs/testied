# 3D 최고 화질 다운로드 수정: 변경분과 호출부

운영 0.1.1.1 응답과 로컬 파일의 차이입니다. `public/scripts/room3d.js`에서 바뀐 곳은 `fetchBytes` 하나입니다.

```diff
--- live-0.1.1.1/scripts/room3d.js
+++ local/scripts/room3d.js
@@ -222,72 +222,82 @@
     THREE = await import("three");
     Spark = await import("/vendor/spark-2.4.0/dist/spark.module.min.js");
   } catch (e) {
     started = false;
     showOverlay(S.failedNetwork, true);
     setStatus(S.failedNetwork);
     return;
   }
   try {
     build(THREE, Spark, geo, spzBytes);
   } catch (e) {
     showOverlay(S.failedCapability, false);
     setStatus(S.failedCapability);
   }
 }
 retryBtn.addEventListener("click", start);
 
 // The 100k-splat world opens fast; the same world then loads in the background at 500k splats
 // and replaces it once decoded. Same world, same frame, so pins and the floor grid still fit.
 // Only the visitor's own "save data" setting skips it: the browser's connection estimate
 // (effectiveType) often reads "3g" on a fast line right after a page loads, so it is not used.
 // Full resolution (1.92M splats, ~28 MB in parts under the 25 MiB asset limit) loads only when
 // the visitor asks for it with the button in the corner, and only on a desktop computer.
 // A failed step keeps the room it already shows.
+// When one part fails the attempt is over: its other requests are cancelled and nothing more
+// is reported, so a chunk that arrives late cannot change what the page says after the failure.
 async function fetchBytes(urls, total, onProgress) {
+  const controller = new AbortController();
   let loaded = 0;
-  const parts = await Promise.all(
-    urls.map(async (u) => {
-      const res = await fetch(u);
-      if (!res.ok || !res.body) throw new Error(`${u}: ${res.status}`);
-      const reader = res.body.getReader();
-      const chunks = [];
-      for (;;) {
-        const { done, value } = await reader.read();
-        if (done) break;
-        chunks.push(value);
-        loaded += value.length;
-        onProgress && onProgress(Math.min(loaded / total, 1));
-      }
-      const part = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
-      let o = 0;
-      for (const c of chunks) {
-        part.set(c, o);
-        o += c.length;
-      }
-      return part;
-    }),
-  );
+  let parts;
+  try {
+    parts = await Promise.all(
+      urls.map(async (u) => {
+        const res = await fetch(u, { signal: controller.signal });
+        if (!res.ok || !res.body) throw new Error(`${u}: ${res.status}`);
+        const reader = res.body.getReader();
+        const chunks = [];
+        for (;;) {
+          const { done, value } = await reader.read();
+          if (controller.signal.aborted) throw new Error(`${u}: cancelled`);
+          if (done) break;
+          chunks.push(value);
+          loaded += value.length;
+          onProgress && onProgress(Math.min(loaded / total, 1));
+        }
+        const part = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
+        let o = 0;
+        for (const c of chunks) {
+          part.set(c, o);
+          o += c.length;
+        }
+        return part;
+      }),
+    );
+  } catch (error) {
+    controller.abort();
+    throw error;
+  }
   const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
   let o = 0;
   for (const p of parts) {
     out.set(p, o);
     o += p.length;
   }
   return out;
 }
 
 const detailBox = document.getElementById("detail");
 const detailBtn = document.getElementById("detail-btn");
 const detailNote = document.getElementById("detail-note");
 const mb = (n) => (n / 1e6).toFixed(1);
 
 function sharpen(Spark, scene, room) {
   let current = room;
   let next = null;
   const swapIn = async (step, onProgress) => {
     // Do not download while the dialog is closed.
     while (!roomVisible) await new Promise((r) => setTimeout(r, 1000));
     const bytes = await fetchBytes(step.urls, step.bytes, onProgress);
     if (bytes.length !== step.bytes) throw new Error(`size ${bytes.length} != ${step.bytes}`);
     next = new Spark.SplatMesh({ fileBytes: bytes });
     next.quaternion.copy(room.quaternion);
```

## 호출부 (변경 없음)

`swapIn`이 `fetchBytes`를 부르고, 버튼의 클릭 처리기가 진행률과 실패를 화면에 씁니다. 500k 자동 단계는 `onProgress` 없이 부릅니다.

```js
function sharpen(Spark, scene, room) {
  let current = room;
  let next = null;
  const swapIn = async (step, onProgress) => {
    // Do not download while the dialog is closed.
    while (!roomVisible) await new Promise((r) => setTimeout(r, 1000));
    const bytes = await fetchBytes(step.urls, step.bytes, onProgress);
    if (bytes.length !== step.bytes) throw new Error(`size ${bytes.length} != ${step.bytes}`);
    next = new Spark.SplatMesh({ fileBytes: bytes });
    next.quaternion.copy(room.quaternion);
    next.visible = false;
    scene.add(next);
    await next.initialized;
    next.visible = true;
    scene.remove(current);
    current.dispose?.();
    current = next;
    next = null;
    stage.dataset.detail = step.tag;
  };
  const dropPending = () => {
    if (!next) return;
    scene.remove(next);
    next.dispose?.();
    next = null;
  };

  // Full resolution needs a desktop: a fine pointer, a large screen and enough memory.
  const desktop = !coarse && Math.min(screen.width, screen.height) >= 700 && (navigator.deviceMemory ?? 8) >= 8;
  const offerFull = () => {
    if (!desktop || !config.spzFull) return;
    const full = { urls: config.spzFull, bytes: config.spzFullBytes, tag: "full" };
    detailBtn.textContent = S.detailOffer;
    detailNote.textContent = fill(S.detailNote, { mb: mb(full.bytes) });
    detailBox.hidden = false;
    let busy = false;
    detailBtn.addEventListener("click", async () => {
      if (busy || compactView.matches) return;
      busy = true;
      detailBtn.disabled = true;
      detailBtn.textContent = fill(S.detailLoading, { p: 0 });
      try {
        await swapIn(full, (p) => {
          detailBtn.textContent = p < 1 ? fill(S.detailLoading, { p: Math.floor(p * 100) }) : S.detailBuilding;
        });
        detailBtn.textContent = S.detailDone;
        detailNote.textContent = "";
      } catch (e) {
        dropPending();
        busy = false;
        detailBtn.disabled = false;
        detailBtn.textContent = S.detailRetry;
      }
    });
  };

  const saveData = navigator.connection?.saveData === true;
  if (saveData || !config.spzHd) {
    offerFull();
    return;
  }
  swapIn({ urls: [config.spzHd], bytes: config.spzHdBytes, tag: "500k" })
    .catch(dropPending)
    .finally(offerFull);
}
```

## 실패 뒤에 진행률이 다시 쓰이지 않는 이유 (순서)

1. 한 조각이 실패하면 `Promise.all`이 거부되고, `fetchBytes`의 `catch`가 `controller.abort()`를 부른 다음 오류를 다시 던집니다. 호출부의 `catch`(재시도 문구를 쓰는 곳)는 그 뒤에 실행됩니다.
2. 다른 조각의 읽기 루프는 청크를 받을 때마다 `controller.signal.aborted`를 먼저 확인하고, 중단됐으면 `onProgress`를 부르지 않고 예외로 끝납니다. 실제 브라우저에서는 중단 시 `reader.read()` 자체가 거부됩니다.
3. 1번의 실패와 `abort()` 사이에 이미 대기 중이던 청크가 진행률을 한 번 쓸 수는 있습니다. 그 경우에도 호출부의 `catch`가 같은 마이크로태스크 처리 안에서 그 뒤에 실행되어 재시도 문구가 마지막에 쓰입니다. 화면이 그 사이에 그려지지 않습니다.
4. 재시도는 새 `AbortController`와 새 `loaded` 값으로 시작하므로, 실패한 시도의 스트림은 재시도의 진행률에 섞이지 않습니다.

브라우저 실측은 `handoff/claude-fix-20261113-room-browser.json`에 있습니다(수정 전후의 버튼 문구 변화 전체, 서버 기록, 재시도 결과).
