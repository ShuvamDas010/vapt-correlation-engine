fn main() {
    // migrations folder badle to project dobara compile hoga.
    println!("cargo:rerun-if-changed=migrations");
}