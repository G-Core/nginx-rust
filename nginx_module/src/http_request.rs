/*
 * Copyright 2024 G-Core Innovations SARL
 */

#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use std::{
    collections::HashMap,
    marker::PhantomData,
    ops::{Deref, DerefMut},
};

use anyhow::Ok;

use super::{NgxStr, Pool};
use crate::{
    bindings::{
        ngx_alloc_chain_link, ngx_buf_t, ngx_chain_s, ngx_hash_find, ngx_hash_key,
        ngx_http_core_main_conf_t, ngx_http_core_module, ngx_http_core_run_phases,
        ngx_http_discard_request_body, ngx_http_finalize_request, ngx_http_get_indexed_variable,
        ngx_http_headers_in_t, ngx_http_headers_out_t, ngx_http_output_filter,
        ngx_http_parse_multi_header_lines, ngx_http_request_t, ngx_http_run_posted_requests,
        ngx_http_send_header, ngx_http_variable_t, ngx_list_part_t, ngx_list_push, ngx_list_t,
        ngx_module_t, ngx_pcalloc, ngx_posted_events, ngx_table_elt_t,
    },
    connection::Connection,
    ngx_post_event, ngx_str_t,
    var::NginxVar,
    wrappers::IndexedVar,
    Log, NGX_ERROR, NGX_OK,
};
#[cfg(not(nginx_version_1023000))]
use crate::{
    bindings::{ngx_array_push, ngx_array_t, NGX_DECLINED, NGX_DONE, NGX_ERROR, NGX_OK},
    wrappers::array_init,
};

pub struct HttpRequestAndContext<'a, Ctx>(ngx_http_request_t, PhantomData<&'a Ctx>);

pub struct HttpRequest<'a>(ngx_http_request_t, PhantomData<&'a ()>);

pub struct HeadersIn<'a>(ngx_http_headers_in_t, PhantomData<&'a ()>);
pub struct HeadersOut<'a>(ngx_http_headers_out_t, PhantomData<&'a ()>);

pub struct HeaderList<'a>(ngx_list_t, PhantomData<&'a ()>);

pub struct HeadersIter<'a> {
    part: *const ngx_list_part_t,
    elt_idx: usize,
    _phantom: PhantomData<&'a ()>,
}

impl<'a, Ctx: Default> HttpRequestAndContext<'a, Ctx> {
    ///
    /// # Safety
    ///  
    ///  `ptr` should be a valid ngx_http_request_t pointer
    ///
    pub unsafe fn from_raw<'b>(ptr: *mut ngx_http_request_t) -> Option<&'b mut Self> {
        (ptr as *mut Self).as_mut()
    }

    pub fn split(
        &mut self,
        module: &ngx_module_t,
    ) -> anyhow::Result<(&mut HttpRequest<'a>, &mut Ctx)> {
        unsafe {
            let req = &mut *(&mut self.0 as *mut ngx_http_request_t as *mut HttpRequest);
            let ptr = self.0.ctx.add(module.ctx_index);
            let ctx = if (*ptr).is_null() {
                let Some(pool) = Pool::from_raw(self.0.pool) else {
                    return Err(anyhow::anyhow!(
                        "Request pool is null when splitting request"
                    ));
                };
                let ctx = pool.alloc()?;

                *ptr = (ctx as *mut Ctx).cast();
                ctx
            } else {
                &mut *(*ptr).cast()
            };
            Ok((req, ctx))
        }
    }

    // get raw pointer to request structure
    pub fn get_request_pointer(&mut self) -> *mut ngx_http_request_t {
        &mut self.0 as *mut ngx_http_request_t
    }

    // send prepared headers
    // headers should be prepared in headers_out structure
    /// # Safety
    /// you have to ensure that headers_out is properly initialized
    /// no checks for that are performed
    pub unsafe fn send_headers(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            NGX_OK == ngx_http_send_header(self.get_request_pointer()) as u32,
            "failed to send headers, ngx response"
        );
        Ok(())
    }

    // request allocation of chain_link structure from nginx's pool
    // returns pointer to allocated structure
    // return is guaranteed to be proper
    pub fn alloc_chain_link(&mut self) -> *mut ngx_chain_s {
        unsafe { ngx_alloc_chain_link(self.0.pool) }
    }

    // request allocation of chain_link structure from nginx's pool
    // returns pointer to allocated structure
    // return is guaranteed to be proper
    pub fn alloc_buf(&mut self) -> *mut ngx_buf_t {
        unsafe { ngx_pcalloc(self.0.pool, std::mem::size_of::<ngx_buf_t>()) as *mut ngx_buf_t }
    }

    // request sending the prepared body
    // body have to be prepared in ngx_chain_s structure
    // TODO:esvi builderf for it?
    // TODO:esvi any returns
    /// # Safety
    /// you have to ensure that chain is properly initialized
    /// no checks for that are performed
    pub unsafe fn send_body(&mut self, chain: *mut ngx_chain_s) {
        ngx_http_output_filter(&mut self.0 as *mut ngx_http_request_t, chain);
    }
}

impl<'a, Ctx> Deref for HttpRequestAndContext<'a, Ctx> {
    type Target = HttpRequest<'a>;

    fn deref(&self) -> &Self::Target {
        unsafe { &*(&self.0 as *const ngx_http_request_t as *const HttpRequest) }
    }
}

impl<'a, Ctx> DerefMut for HttpRequestAndContext<'a, Ctx> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *(&mut self.0 as *mut ngx_http_request_t as *mut HttpRequest) }
    }
}

impl<'a> HttpRequest<'a> {
    pub fn get_loc_config<'b, Config>(&self, module: &ngx_module_t) -> Option<&'b Config> {
        unsafe {
            let conf = (*(*self.0.main).loc_conf.add(module.ctx_index)) as *const Config;
            conf.as_ref()
        }
    }

    /// # Safety
    /// access to that pointer could be safe
    /// please ensure that you know what you are doing
    /// check the nginx documentation for further details
    pub unsafe fn get_main_config<'b, Config>(&self, module: &ngx_module_t) -> Option<&'b Config> {
        let conf = (*(*self.0.main).main_conf.add(module.ctx_index)) as *const Config;
        conf.as_ref()
    }

    pub fn is_main(&self) -> bool {
        std::ptr::eq(&self.0, self.0.main)
    }

    pub fn internal(&self) -> bool {
        self.0.internal() != 0
    }

    pub fn pool(&self) -> Option<&'a Pool> {
        unsafe { Pool::from_raw_ref(self.0.pool) }
    }

    pub(crate) unsafe fn ptr_mut(&self) -> *mut ngx_http_request_t {
        (&self.0 as *const ngx_http_request_t).cast_mut()
    }

    pub fn connection(&self) -> Option<&Connection> {
        unsafe { Connection::from_raw(self.0.connection) }
    }

    pub fn log(&self) -> &Log {
        unsafe { Log::new((*self.0.connection).log) }
    }

    pub fn user_agent(&self) -> Option<NgxStr> {
        unsafe {
            let user_agent = self.0.headers_in.user_agent;
            if user_agent.is_null() {
                None
            } else {
                Some(NgxStr::from_raw((*self.0.headers_in.user_agent).value))
            }
        }
    }

    #[cfg(not(nginx_version_1023000))]
    pub fn cookie(&self, name: NgxStr) -> Option<NgxStr<'a>> {
        let mut cookie = NgxStr::default();
        if unsafe {
            ngx_http_parse_multi_header_lines(
                (&self.0.headers_in.cookies as *const ngx_array_t).cast_mut(),
                name.as_mut_ptr_unsafe(),
                cookie.as_mut_ptr(),
            )
        } == NGX_DECLINED as isize
        {
            None
        } else {
            Some(cookie)
        }
    }

    #[cfg(nginx_version_1023000)]
    pub fn cookie(&self, name: NgxStr) -> Option<NgxStr<'a>> {
        let mut cookie = NgxStr::default();
        if unsafe {
            ngx_http_parse_multi_header_lines(
                (&self.0 as *const ngx_http_request_t).cast_mut(),
                self.0.headers_in.cookie,
                name.as_mut_ptr_unsafe(),
                cookie.as_mut_ptr(),
            )
            .is_null()
        } {
            None
        } else {
            Some(cookie)
        }
    }

    pub fn set_cookie(&self, data: NgxStr<'a>) -> anyhow::Result<()> {
        unsafe {
            let cookie =
                ngx_list_push(&self.0.headers_out.headers as *const ngx_list_t as *mut ngx_list_t)
                    as *mut ngx_table_elt_t;
            anyhow::ensure!(!cookie.is_null());
            let cookie = &mut *cookie;
            cookie.hash = 1;
            cookie.key = NgxStr::new_from_array(b"Set-Cookie").inner();
            cookie.value = data.inner();

            Ok(())
        }
    }

    pub fn set_location(&mut self, data: NgxStr<'a>) -> anyhow::Result<()> {
        unsafe {
            let value =
                ngx_list_push(&self.0.headers_out.headers as *const ngx_list_t as *mut ngx_list_t)
                    as *mut ngx_table_elt_t;
            anyhow::ensure!(!value.is_null());
            let value = &mut *value;
            value.hash = 1;
            value.key = NgxStr::new_from_array(b"Location").inner();
            value.value = data.inner();

            self.0.headers_out.location = value;

            Ok(())
        }
    }

    /// Atomically update the request URL: path, query string and unparsed_uri.
    /// All three nginx fields (`uri`, `args`, `unparsed_uri`) are updated and
    /// `valid_unparsed_uri` flag is cleared so nginx will rebuild it if needed.
    ///
    /// `path` should be just the path (e.g. `/foo/bar`).
    /// `query` should be the query string without leading `?` (empty for no query).
    pub fn set_url(&mut self, path: &[u8], query: &[u8]) -> anyhow::Result<()> {
        let pool = self
            .pool()
            .ok_or_else(|| anyhow::anyhow!("request pool is null"))?;

        let path_ngx = NgxStr::with_pool(pool, path)?;
        let query_ngx = NgxStr::with_pool(pool, query)?;
        let unparsed = if query.is_empty() {
            NgxStr::with_pool(pool, path)?
        } else {
            let mut buf = Vec::with_capacity(path.len() + 1 + query.len());
            buf.extend_from_slice(path);
            buf.push(b'?');
            buf.extend_from_slice(query);
            NgxStr::with_pool(pool, &buf)?
        };

        self.0.uri = path_ngx.inner();
        self.0.args = query_ngx.inner();
        self.0.unparsed_uri = unparsed.inner();
        self.0.set_valid_unparsed_uri(0);

        Ok(())
    }

    pub fn headers_out_ref(&mut self) -> &mut ngx_http_headers_out_t {
        &mut self.0.headers_out
    }

    pub fn headers_in(&self) -> &HeadersIn<'a> {
        unsafe { &*(&self.0.headers_in as *const ngx_http_headers_in_t as *const HeadersIn) }
    }

    pub fn headers_in_mut(&mut self) -> &mut HeadersIn<'a> {
        unsafe { &mut *(&mut self.0.headers_in as *mut ngx_http_headers_in_t as *mut HeadersIn) }
    }

    pub fn headers_out(&self) -> &HeadersOut<'a> {
        unsafe { &*(&self.0.headers_out as *const ngx_http_headers_out_t as *const HeadersOut) }
    }

    pub fn headers_out_mut(&mut self) -> &mut HeadersOut<'a> {
        unsafe { &mut *(&mut self.0.headers_out as *mut ngx_http_headers_out_t as *mut HeadersOut) }
    }

    // TODO:esavier its not named uri but it returns only path
    // TODO:consider either helper or change results to Strings
    pub fn unparsed_uri(&self) -> NgxStr {
        unsafe { NgxStr::from_raw(self.0.unparsed_uri) }
    }

    pub fn uri(&self) -> NgxStr {
        unsafe { NgxStr::from_raw(self.0.uri) }
    }

    pub fn uri_args(&self) -> NgxStr {
        unsafe { NgxStr::from_raw(self.0.args) }
    }

    pub fn uri_extension(&self) -> NgxStr {
        unsafe { NgxStr::from_raw(self.0.exten) }
    }

    pub fn uri_schema(&self) -> NgxStr {
        unsafe { NgxStr::from_raw(self.0.schema) }
    }

    pub fn uri_method(&self) -> NgxStr {
        unsafe { NgxStr::from_raw(self.0.method_name) }
    }

    pub fn request_line(&self) -> NgxStr {
        unsafe { NgxStr::from_raw(self.0.request_line) }
    }

    // constructs url::Url from request args
    // schema and base are fake, and path is empty.
    // used to get easy access to query params with validation
    pub fn arg_map(&self) -> HashMap<String, String> {
        let args = String::from_utf8_lossy(self.uri_args().as_bytes());
        let url = url::Url::try_from(format!("data:text/plain?{}", args).as_str()).unwrap();
        let mut map: HashMap<String, String> = HashMap::new();
        for (key, value) in url.query_pairs() {
            map.insert(key.to_string(), value.to_string());
        }
        map
    }

    pub fn server(&self) -> NgxStr {
        unsafe { NgxStr::from_raw(self.0.headers_in.server) }
    }

    pub fn is_ssl(&self) -> bool {
        unsafe { !(*self.0.connection).ssl.is_null() }
    }

    pub fn clear_accept_ranges(&mut self) {
        unsafe {
            self.0.set_allow_ranges(0);
            if !self.0.headers_out.accept_ranges.is_null() {
                (*self.0.headers_out.accept_ranges).hash = 0;
                self.0.headers_out.accept_ranges = std::ptr::null_mut();
            }
        }
    }

    pub fn clear_last_modified(&mut self) {
        unsafe {
            self.0.headers_out.last_modified_time = -1;
            if !self.0.headers_out.last_modified.is_null() {
                (*self.0.headers_out.last_modified).hash = 0;
                self.0.headers_out.last_modified = std::ptr::null_mut();
            }
        }
    }

    pub fn clear_content_length(&mut self) {
        unsafe {
            self.0.headers_out.content_length_n = -1;
            if !self.0.headers_out.content_length.is_null() {
                (*self.0.headers_out.content_length).hash = 0;
                self.0.headers_out.content_length = std::ptr::null_mut();
            }
        }
    }

    pub fn clear_etag(&mut self) {
        unsafe {
            if !self.0.headers_out.etag.is_null() {
                (*self.0.headers_out.etag).hash = 0;
                self.0.headers_out.etag = std::ptr::null_mut();
            }
        }
    }

    pub fn set_no_cache(&mut self) -> anyhow::Result<()> {
        unsafe {
            let mut e = self.0.headers_out.expires;
            if e.is_null() {
                e = ngx_list_push(&mut self.0.headers_out.headers) as *mut ngx_table_elt_t;
                anyhow::ensure!(!e.is_null());
            }
            self.0.headers_out.expires = e;
            (*e).hash = 1;
            (*e).key = NgxStr::new_from_array(b"Expires").inner();
            (*e).value = NgxStr::new_from_array(b"Thu, 01 Jan 1970 00:00:01 GMT").inner();

            let mut cc;
            #[cfg(not(nginx_version_1023000))]
            {
                let mut ccp = self.0.headers_out.cache_control.elts as *mut *mut ngx_table_elt_t;
                if ccp.is_null() {
                    anyhow::ensure!(
                        array_init(
                            &mut self.0.headers_out.cache_control,
                            self.0.pool,
                            1,
                            std::mem::size_of::<*mut ngx_table_elt_t>()
                        ) == NGX_OK as isize
                    );
                    ccp = ngx_array_push(&mut self.0.headers_out.cache_control).cast();
                    anyhow::ensure!(!ccp.is_null());
                    cc = ngx_list_push(&mut self.0.headers_out.headers) as *mut ngx_table_elt_t;
                    anyhow::ensure!(!cc.is_null());
                    (*cc).hash = 1;
                    (*cc).key = NgxStr::new_from_array(b"Cache-Control").inner();
                    *ccp = cc;
                } else {
                    let slice =
                        std::slice::from_raw_parts_mut(ccp, self.0.headers_out.cache_control.nelts);
                    for s in &mut slice[1..] {
                        (**s).hash = 0;
                    }
                    cc = slice[0];
                };
            }

            #[cfg(nginx_version_1023000)]
            {
                cc = self.0.headers_out.cache_control;
                if cc.is_null() {
                    cc = ngx_list_push(&mut self.0.headers_out.headers) as *mut ngx_table_elt_t;
                    anyhow::ensure!(!cc.is_null());
                    self.0.headers_out.cache_control = cc;
                    (*cc).next = std::ptr::null_mut();
                    (*cc).hash = 1;
                    (*cc).key = NgxStr::new_from_array(b"Cache-Control").inner();
                } else {
                    let mut iter = (*cc).next;
                    while !iter.is_null() {
                        (*iter).hash = 0;
                        iter = (*iter).next;
                    }
                    (*cc).next = std::ptr::null_mut();
                }
            }
            (*cc).value = NgxStr::new_from_array(b"no-cache").inner();
        }
        Ok(())
    }

    pub fn get_indexed_var(&self, var: IndexedVar) -> Option<NgxStr> {
        unsafe {
            let var_value = ngx_http_get_indexed_variable(
                &self.0 as *const ngx_http_request_t as *mut ngx_http_request_t,
                var.0 as usize,
            );
            if var_value.is_null() {
                None
            } else {
                let var_value = &*var_value;
                if var_value.valid() != 0 && var_value.not_found() == 0 {
                    Some(NgxStr::from_raw(ngx_str_t {
                        len: var_value.len() as usize,
                        data: var_value.data,
                    }))
                } else {
                    None
                }
            }
        }
    }

    pub fn set_indexed_var(&self, var: IndexedVar, value: NgxStr) {
        unsafe {
            let var_value = ngx_http_get_indexed_variable(
                &self.0 as *const ngx_http_request_t as *mut ngx_http_request_t,
                var.0 as usize,
            );
            if !var_value.is_null() {
                let var_value = &mut *var_value;
                var_value.set_not_found(0);
                var_value.set_valid(1);
                var_value.set_len(value.inner().len as u32);
                var_value.data = value.inner().data;
            }
        }
    }

    pub fn accept_encoding(&self) -> Option<NgxStr<'a>> {
        let accept_enconding_entry = self.0.headers_in.accept_encoding;
        if accept_enconding_entry.is_null() {
            None
        } else {
            unsafe {
                let accept_encoding = (*accept_enconding_entry).value;
                Some(NgxStr::from_raw(accept_encoding))
            }
        }
    }

    pub fn id(&self) -> usize {
        (&self.0 as *const ngx_http_request_t) as usize
    }

    pub fn from_id<'b>(id: usize) -> &'b mut Self {
        let p = id as *mut ngx_http_request_t as *mut Self;
        unsafe { p.as_mut().unwrap() }
    }

    pub fn from_raw<'b>(raw: *mut ngx_http_request_t) -> Option<&'b mut Self> {
        let p = raw as *mut Self;
        unsafe { p.as_mut() }
    }

    pub fn resume(&self) {
        let r = &self.0 as *const ngx_http_request_t as *mut ngx_http_request_t;

        unsafe {
            // Capture the connection before re-entering the phase engine: the
            // request may be finalized and freed inside it. This mirrors
            // ngx_http_request_handler(), which reads `c` from the event and
            // only then runs the handler.
            let c = (*r).connection;

            ngx_http_core_run_phases(r);

            // Resuming here means the rest of the request -- content
            // phase, output filters, finalize -- runs on this stack, which is
            // the daemon callback's, not ngx_http_request_handler()'s. Nothing
            // above us drains r->main->posted_requests, so a subrequest posted
            // during the resume (the slice filter posts one per slice boundary)
            // is orphaned until some unrelated event happens to touch the
            // connection. For a range crossing a slice boundary that meant the
            // client got the first slice's tail and then nothing until it gave
            // up at the router's 30s proxy_read_timeout, logged as
            // body_bytes_sent=0 with request_completion=OK.
            //
            // ngx_http_run_posted_requests() checks c->destroyed first, so it
            // is safe on a connection torn down by the phase run above.
            ngx_http_run_posted_requests(c);
        }
    }

    pub fn find_var(&self, var_name: &[u8]) -> Option<&NginxVar> {
        unsafe {
            let cmcf = ((*self.0.main_conf).add(ngx_http_core_module.ctx_index))
                as *mut ngx_http_core_main_conf_t;

            let hash_bot = ngx_hash_key(var_name.as_ptr().cast_mut(), var_name.len());
            let var: *mut ngx_http_variable_t = ngx_hash_find(
                &mut (*cmcf).variables_hash,
                hash_bot,
                var_name.as_ptr().cast_mut(),
                var_name.len(),
            )
            .cast();

            if var.is_null() {
                for i in 0..(*cmcf).variables.nelts {
                    let var = ((*cmcf).variables.elts as *mut ngx_http_variable_t).add(i);
                    if var_name == std::slice::from_raw_parts((*var).name.data, (*var).name.len) {
                        return NginxVar::new(var);
                    }
                }
            }

            NginxVar::new(var)
        }
    }

    pub fn set_filter_need_buffering(&self) {
        unsafe { (*self.0.request_body).set_filter_need_buffering(1) };
    }

    pub fn post_read_event(&self) {
        unsafe {
            ngx_post_event((*self.0.connection).read, &mut ngx_posted_events);
        }
    }

    pub fn inner(&self) -> *mut ngx_http_request_t {
        (&self.0 as *const ngx_http_request_t).cast_mut()
    }

    /// Send a local response with status, headers, and body.
    /// Headers are provided as an iterator of `(key, value)` byte pairs.
    ///
    /// This does NOT call `ngx_http_finalize_request` — the caller MUST call
    /// [`HttpRequest::finalize`] (typically with the returned `rc`) after any
    /// remaining logging, and then return `NGX_DONE` (-4) from the phase
    /// handler. Without the `finalize` call, the request/connection would leak
    /// until nginx times it out, eventually exhausting `worker_connections`.
    ///
    /// Returns the `ngx_http_output_filter` result, or `NGX_AGAIN` when the
    /// response is header-only. `NGX_AGAIN` is **not** a failure: it means the
    /// data is queued and nginx's writer will flush it.
    ///
    /// # Safety
    /// Caller must ensure the request is still valid. Whether a response was
    /// already sent is checked here rather than assumed.
    pub unsafe fn send_local_response<K, V>(
        &mut self,
        status: usize,
        headers: impl Iterator<Item = (K, V)>,
        body: &[u8],
    ) -> anyhow::Result<isize>
    where
        K: AsRef<[u8]>,
        V: AsRef<[u8]>,
    {
        let pool = self.pool().ok_or_else(|| anyhow::anyhow!("pool is null"))?;

        // Something else already responded — the cache, an earlier phase, an
        // error page. Sending again trips nginx's own "header already sent"
        // alert and corrupts the response that is already on the wire, so fail
        // before touching `headers_out`.
        anyhow::ensure!(self.0.header_sent() == 0, "response already sent");

        // The request ends here with a locally generated response, usually
        // before anything read the client request body. nginx requires the
        // body to be discarded (or read) before a keep-alive connection is
        // reused: otherwise the unread body bytes are parsed as the next
        // request on that connection, which is HTTP request smuggling.
        //
        // This is a no-op when there is no body or when it was already read
        // or discarded. If discarding fails (e.g. a malformed chunked body)
        // the connection cannot be made safe for reuse, so close it after
        // this response instead.
        //
        // The final response is already decided, so an `Expect: 100-continue`
        // must not be answered with "100 Continue": that would only make the
        // client upload a body that is thrown away. nginx skips the interim
        // response when the request has no Expect header, so drop the parsed
        // header. (nginx itself sets `r->expect_tested` here, but that is a
        // bitfield: the generated setter wrote another bit of the request on
        // the preprod build and made every local response fail with "header
        // already sent". A plain pointer field does not depend on bitfield
        // layout.)
        self.0.headers_in.expect = std::ptr::null_mut();
        if ngx_http_discard_request_body(self.ptr_mut()) != NGX_OK as isize {
            self.0.set_keepalive(0);
        }

        for (key, value) in headers {
            let ngx_key = NgxStr::with_pool(pool, key.as_ref())?;
            let ngx_value = NgxStr::with_pool(pool, value.as_ref())?;
            let h = (ngx_list_push(&mut self.0.headers_out.headers) as *mut ngx_table_elt_t)
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("cannot push to headers_out list"))?;
            h.hash = 1;
            h.key = ngx_key.inner();
            h.value = ngx_value.inner();
            h.lowcase_key = ngx_key.inner().data;
            h.next = std::ptr::null_mut();
        }

        self.0.headers_out.status = status;
        self.0.headers_out.content_length_n = body.len() as i64;

        // Same contract as every `ngx_http_send_header` caller inside nginx:
        //
        //     if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) { return rc; }
        //
        // A failure is NGX_ERROR or an HTTP status code. NGX_AGAIN (-2) means
        // the header is buffered because the socket was not writable yet, which
        // is normal and must not be reported as an error — doing so made the
        // caller finalize with NGX_ERROR and abort a response that was fine.
        let rc = ngx_http_send_header(self.ptr_mut());
        anyhow::ensure!(
            rc != NGX_ERROR as isize && rc <= NGX_OK as isize,
            "ngx_http_send_header failed: rc={rc}"
        );

        // No body is allowed: HEAD, 204, 304, or a filter said so. Pushing a
        // buffer anyway would desynchronise the response.
        if self.0.header_only() != 0 {
            return Ok(rc);
        }

        let buf = ngx_pcalloc(self.0.pool, std::mem::size_of::<ngx_buf_t>()) as *mut ngx_buf_t;
        anyhow::ensure!(!buf.is_null(), "failed to allocate response buffer");
        if !body.is_empty() {
            let data = ngx_pcalloc(self.0.pool, body.len()) as *mut u8;
            anyhow::ensure!(!data.is_null(), "failed to allocate response body");
            std::ptr::copy_nonoverlapping(body.as_ptr(), data, body.len());
            (*buf).pos = data;
            (*buf).last = data.add(body.len());
            (*buf).set_memory(1);
        }
        (*buf).set_last_buf(1);
        (*buf).set_last_in_chain(1);
        let chain = ngx_alloc_chain_link(self.0.pool);
        anyhow::ensure!(!chain.is_null(), "failed to allocate chain link");
        (*chain).buf = buf;
        (*chain).next = std::ptr::null_mut();
        let rc = ngx_http_output_filter(self.ptr_mut(), chain);

        Ok(rc)
    }

    /// Finalize the request with the given `rc` by calling `ngx_http_finalize_request`.
    /// This may close the request and free its memory pool, so callers must ensure no Rust
    /// references to the request outlive this call.
    ///
    /// Typical pattern for a local response from a phase handler:
    ///
    /// ```ignore
    /// let r = request.inner();
    /// let rc = unsafe { request.send_local_response(status, headers, body) };
    /// // ... any logging that needs the request ...
    /// unsafe { HttpRequest::finalize_request(r, rc.unwrap_or(crate::NGX_ERROR as isize)) };
    /// return NGX_DONE as isize;
    /// ```
    pub unsafe fn finalize_request(r: *mut ngx_http_request_t, rc: isize) {
        ngx_http_finalize_request(r, rc);
    }
}

impl<'a> HeaderList<'a> {
    pub fn iter(&self) -> HeadersIter<'a> {
        HeadersIter {
            part: &self.0.part,
            elt_idx: 0,
            _phantom: PhantomData,
        }
    }

    pub fn set(&mut self, name: NgxStr<'a>, value: NgxStr<'a>) {
        let mut part_opt = Some(&mut self.0.part);
        while let Some(part) = part_opt {
            let elems = unsafe {
                std::slice::from_raw_parts_mut(part.elts as *mut ngx_table_elt_t, part.nelts)
            };
            for elem in elems {
                if unsafe { NgxStr::from_raw(elem.key) }.eq_ignore_ascii_case(&name) {
                    elem.value = value.inner();
                }
            }
            part_opt = unsafe { part.next.as_mut() };
        }
    }

    pub fn add(&mut self, name: NgxStr<'a>, value: NgxStr<'a>) -> anyhow::Result<()> {
        let h = unsafe {
            (ngx_list_push(&mut self.0) as *mut ngx_table_elt_t)
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("Cannot push to header list"))?
        };
        h.hash = 1;
        h.key = name.inner();
        h.value = value.inner();
        h.lowcase_key = name.inner().data;
        h.next = std::ptr::null_mut();
        Ok(())
    }

    pub fn remove(&mut self, name: NgxStr<'a>) {
        self.set(name, NgxStr::null())
    }
}

impl<'a> Deref for HeadersIn<'a> {
    type Target = HeaderList<'a>;

    fn deref(&self) -> &Self::Target {
        unsafe { &*(&self.0.headers as *const ngx_list_t as *const HeaderList<'a>) }
    }
}

impl<'a> DerefMut for HeadersIn<'a> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *(&mut self.0.headers as *mut ngx_list_t as *mut HeaderList<'a>) }
    }
}

impl<'a> Deref for HeadersOut<'a> {
    type Target = HeaderList<'a>;

    fn deref(&self) -> &Self::Target {
        unsafe { &*(&self.0.headers as *const ngx_list_t as *const HeaderList<'a>) }
    }
}

impl<'a> DerefMut for HeadersOut<'a> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *(&mut self.0.headers as *mut ngx_list_t as *mut HeaderList<'a>) }
    }
}

impl<'a> HeadersOut<'a> {
    pub fn iter(&self) -> HeadersIter<'a> {
        HeadersIter {
            part: &self.0.headers.part,
            elt_idx: 0,
            _phantom: PhantomData,
        }
    }
}

impl<'a> Iterator for HeadersIter<'a> {
    type Item = (NgxStr<'a>, NgxStr<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.part.is_null() {
            None
        } else {
            unsafe {
                let len = (*self.part).nelts;
                if self.elt_idx >= len {
                    return None;
                }
                let elem_base = (*self.part).elts as *const ngx_table_elt_t;
                let elem = elem_base.add(self.elt_idx);
                let result = (
                    NgxStr::from_raw((*elem).key),
                    NgxStr::from_raw((*elem).value),
                );

                self.elt_idx += 1;
                if self.elt_idx >= len {
                    self.elt_idx = 0;
                    self.part = (*self.part).next;
                }

                Some(result)
            }
        }
    }
}
