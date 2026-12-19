/* Compile against Lua 5.1 and LuCI's template_parser/template_utils for a render smoke test. */
#include "template_parser.h"
#include "template_lmo.h"

/* This fixture does not load translation catalogs. */
int lmo_translate_ctxt(const char *key, int keylen, const char *ctx, int ctxlen, char **out, int *outlen) {
    return -1;
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    lua_State *L = luaL_newstate();
    luaL_openlibs(L);
    struct template_parser *parser = template_open(argv[1]);
    if (!parser) return 3;
    int result = lua_load(L, template_reader, parser, argv[1]);
    if (result) {
        template_error(L, parser);
        fprintf(stderr, "%s\n", lua_tostring(L, -1));
        template_close(parser);
        lua_close(L);
        return 1;
    }
    template_close(parser);
    lua_setglobal(L, "render_fixture");
    const char *fixture =
        "rendered = {}\n"
        "function write(s) table.insert(rendered, s) end\n"
        "function include(name) assert(name == 'header' or name == 'footer') end\n"
        "package.preload['luci.model.uci'] = function() return {cursor=function() return {get=function(self, config, section, option) "
        "assert(config == 'arena-radar-router' and section == 'main'); if option == 'admin_token' then return string.rep('a',48) end; "
        "if option == 'ui_port' then return '17993' end; end} end} end\n"
        "render_fixture()\n"
        "local html = table.concat(rendered)\n"
        "assert(html:find('var port = 17993;', 1, true))\n"
        "assert(html:find(string.rep('a',48),1,true))\n"
        "assert(html:find('arena-radar-router-link',1,true))\n";
    if (luaL_dostring(L, fixture)) {
        fprintf(stderr, "%s\n", lua_tostring(L, -1));
        lua_close(L);
        return 1;
    }
    puts("PASS LuCI template compilation and rendering with UCI token/port fixture");
    lua_close(L);
    return 0;
}
