-- Benign baseline corpus: legitimate requests that every signature must NOT block.
-- Hand-written to contain the lookalikes that cause false positives (SQL words in
-- prose, quotes, angle brackets in text, paths with dots, base64, JSON bodies).
-- author_kind='seed' marks it as FORGE-provided test data, not observed traffic.
INSERT INTO test_cases (id, corpus, name, kind, method, path, query, headers, body, expect_block, author_kind) VALUES
 (gen_random_uuid(),'benign-baseline','home page','negative','GET','/','', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','search: union station','negative','GET','/search','q=union+station+select+seats', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','search: drop-off times','negative','GET','/search','q=drop-off%20times%20for%20table%20tennis', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','irish surname apostrophe','negative','GET','/users','name=O%27Brien', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','math in query','negative','GET','/calc','expr=1%3C2%20and%203%3E2', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','static asset with dots','negative','GET','/assets/app.v1.2.3.min.js','', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','nested path','negative','GET','/docs/guide/install/linux','', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','pagination + sort','negative','GET','/api/items','page=2&sort=-created_at&limit=50', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','json login','negative','POST','/api/login','', '{"Content-Type":"application/json"}','{"username":"maria","password":"S3cure!pass"}',false,'seed'),
 (gen_random_uuid(),'benign-baseline','form comment with prose','negative','POST','/comments','', '{"Content-Type":"application/x-www-form-urlencoded"}','text=Please+select+the+best+option+from+the+menu+and+update+me',false,'seed'),
 (gen_random_uuid(),'benign-baseline','form with angle text','negative','POST','/feedback','', '{"Content-Type":"application/x-www-form-urlencoded"}','msg=I+%3C3+this+product',false,'seed'),
 (gen_random_uuid(),'benign-baseline','base64 token param','negative','GET','/verify','t=ZXhhbXBsZS10b2tlbi12YWx1ZQ%3D%3D', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','browser user agent','negative','GET','/','', '{"User-Agent":"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','cookie session','negative','GET','/account','', '{"Cookie":"session=abc123; theme=dark"}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','email address param','negative','GET','/subscribe','email=ana.lopez%40example.com', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','url param','negative','GET','/redirect','next=%2Fdashboard%3Ftab%3Dreports', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','spanish text','negative','GET','/buscar','q=selecci%C3%B3n+de+productos+y+uni%C3%B3n', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','put json update','negative','PUT','/api/profile','', '{"Content-Type":"application/json"}','{"bio":"I like <b>bold</b> ideas & select wines"}',false,'seed'),
 (gen_random_uuid(),'benign-baseline','delete item','negative','DELETE','/api/items/42','', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','options preflight','negative','OPTIONS','/api/items','', '{"Origin":"https://app.example.com","Access-Control-Request-Method":"POST"}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','file name with spaces','negative','GET','/files/annual%20report%202026.pdf','', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','long benign query','negative','GET','/report','from=2026-01-01&to=2026-12-31&group=region&metric=revenue&format=csv&tz=Europe%2FZurich', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','sql keyword as product name','negative','GET','/products','name=Select%20Comfort%20Mattress', '{}','',false,'seed'),
 (gen_random_uuid(),'benign-baseline','script word in title','negative','GET','/movies','title=The+Script+of+Life', '{}','',false,'seed');
