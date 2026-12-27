// Separate entry for an isolated installation with the access API attached.
import { mount } from "./bootstrap";
import { accessHttp } from "./lib/accessHttp";

mount(accessHttp);
